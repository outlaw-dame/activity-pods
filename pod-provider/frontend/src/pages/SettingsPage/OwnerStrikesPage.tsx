import React, { useState } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useLocaleState, useNotify, useTranslate } from 'react-admin';
import { useMutation, useQuery, useQueryClient } from 'react-query';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  TextField,
  Typography
} from '@mui/material';
import PageHeader from '../../layout/PageHeader';
import SurfaceCard from '../../layout/SurfaceCard';
import { colors } from '../../config/tokens';
import { dashboardApi } from './dashboardApi';
import StrikeSummary from './StrikeSummary';
import type { OwnStrike } from '../../utils/moderationStrikes';

const OwnerStrikesPage: React.FC = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const notify = useNotify();
  const queryClient = useQueryClient();
  const [appealing, setAppealing] = useState<string | null>(null);
  const [text, setText] = useState('');

  const { data, isLoading, error } = useQuery<{ strikes?: OwnStrike[] }, Error>(
    'ownStrikes',
    () => dashboardApi.listMyModerationStrikes(),
    { retry: false }
  );
  const appeal = useMutation<unknown, Error, string>(id => dashboardApi.appealModerationStrike(id, text.trim()), {
    onSuccess: () => {
      notify('app.strike.appeal_sent', { type: 'success' });
      setAppealing(null);
    },
    // The dialog stays open, so what was written isn't lost.
    onError: err => notify(err.message, { type: 'error' }),
    onSettled: () => queryClient.invalidateQueries('ownStrikes')
  });

  const strikes = data?.strikes ?? [];

  return (
    <>
      <PageHeader title={translate('app.strike.title')} />
      <Typography sx={{ mb: 2, color: colors.text }}>{translate('app.strike.help')}</Typography>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error.message}
        </Alert>
      )}
      {isLoading && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
          <CircularProgress />
        </Box>
      )}
      {data && strikes.length === 0 && (
        <Typography sx={{ py: 4, textAlign: 'center' }}>{translate('app.strike.none')}</Typography>
      )}

      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {strikes.map(strike => (
          <SurfaceCard key={strike.id}>
            <StrikeSummary strike={strike} />
            {strike.appealOpen && (
              <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1, mt: 1.5 }}>
                <Button
                  variant="outlined"
                  onClick={() => {
                    setText('');
                    setAppealing(strike.id);
                  }}
                >
                  {translate('app.strike.appeal_action')}
                </Button>
                {strike.appealUntil && (
                  <Typography sx={{ fontSize: 13, color: colors.muted }}>
                    {translate('app.strike.appeal_until', {
                      date: new Date(strike.appealUntil).toLocaleDateString(locale, { dateStyle: 'long' })
                    })}
                  </Typography>
                )}
              </Box>
            )}
          </SurfaceCard>
        ))}
      </Box>

      <Dialog
        open={appealing !== null}
        onClose={() => !appeal.isLoading && setAppealing(null)}
        aria-labelledby="own-appeal-title"
        aria-describedby="own-appeal-help"
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle id="own-appeal-title">{translate('app.strike.appeal_action')}</DialogTitle>
        <DialogContent>
          <DialogContentText id="own-appeal-help" sx={{ mb: 2 }}>
            {translate('app.strike.appeal_help')}
          </DialogContentText>
          <TextField
            label={translate('app.strike.appeal_text')}
            value={text}
            onChange={e => setText(e.target.value)}
            inputProps={{ maxLength: 2000 }}
            multiline
            minRows={4}
            fullWidth
            autoFocus
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAppealing(null)} disabled={appeal.isLoading}>
            {translate('ra.action.cancel')}
          </Button>
          <Button
            variant="contained"
            disabled={appeal.isLoading || !text.trim()}
            onClick={() => appealing && appeal.mutate(appealing)}
          >
            {translate('app.strike.appeal_send')}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
};

export default OwnerStrikesPage;

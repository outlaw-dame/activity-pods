import React, { useState } from 'react';
import { useNotify, useTranslate } from 'react-admin';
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
  Tab,
  Tabs,
  TextField,
  Typography
} from '@mui/material';
import PageHeader from '../../layout/PageHeader';
import SurfaceCard from '../../layout/SurfaceCard';
import { dashboardApi } from './dashboardApi';
import StrikeSummary from './StrikeSummary';
import TakedownDialog from './TakedownDialog';
import type { ProviderStrike } from '../../utils/moderationStrikes';

type Filter = 'appealed' | 'hidden' | 'all';
type Decision = { strike: ProviderStrike; uphold: boolean };

/** Hidden spaces have a list of their own: each can be shown again, however many takedowns came after it. */
const QUERIES: Record<Filter, Record<string, string>> = {
  appealed: { limit: '200', status: 'appealed' },
  hidden: { limit: '200', status: 'active', kind: 'space' },
  all: { limit: '200' }
};

const ProviderTakedownsPage: React.FC = () => {
  const translate = useTranslate();
  const notify = useNotify();
  const queryClient = useQueryClient();
  const [filter, setFilter] = useState<Filter>('appealed');
  const [takingDown, setTakingDown] = useState<'post' | 'space' | null>(null);
  // Both stay set while their dialog closes, so its text doesn't change.
  const [decision, setDecision] = useState<Decision | null>(null);
  const [deciding, setDeciding] = useState(false);
  const [note, setNote] = useState('');

  const { data, isLoading, error } = useQuery<{ strikes?: ProviderStrike[] }, Error>(
    ['providerStrikes', filter],
    () => dashboardApi.listModerationStrikes(QUERIES[filter]),
    { retry: false }
  );
  const refresh = () => queryClient.invalidateQueries('providerStrikes');

  const decide = useMutation<unknown, Error, Decision>(
    ({ strike, uphold }) => dashboardApi.decideModerationAppeal(strike.id, { uphold, note: note.trim() || undefined }),
    {
      onSuccess: (_result, { uphold }) => {
        notify(uphold ? 'app.takedown.appeal_upheld' : 'app.takedown.appeal_rejected', { type: 'success' });
        setDeciding(false);
      },
      onError: err => notify(err.message, { type: 'error' }),
      onSettled: refresh
    }
  );
  const showSpace = useMutation<unknown, Error, string>(
    space => dashboardApi.setSpaceTakedown({ space, hidden: false }),
    {
      onSuccess: () => notify('app.takedown.space.shown', { type: 'success' }),
      onError: err => notify(err.message, { type: 'error' }),
      onSettled: refresh
    }
  );

  const openDecision = (strike: ProviderStrike, uphold: boolean) => {
    setDecision({ strike, uphold });
    setNote('');
    setDeciding(true);
  };

  const strikes = data?.strikes ?? [];
  const outcome = decision?.uphold ? `uphold_${decision.strike.kind}` : 'reject';

  return (
    <>
      <PageHeader title={translate('app.dashboard.takedowns')} />
      <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1, mb: 2 }}>
        <Tabs
          value={filter}
          onChange={(_event, next: Filter) => setFilter(next)}
          variant="scrollable"
          allowScrollButtonsMobile
          sx={{ flex: 1, minWidth: { xs: '100%', md: 240 } }}
        >
          <Tab value="appealed" label={translate('app.takedown.tab_appeals')} />
          <Tab value="hidden" label={translate('app.takedown.tab_hidden')} />
          <Tab value="all" label={translate('app.takedown.tab_all')} />
        </Tabs>
        <Button variant="outlined" color="error" onClick={() => setTakingDown('post')}>
          {translate('app.takedown.post.action')}
        </Button>
        <Button variant="outlined" color="error" onClick={() => setTakingDown('space')}>
          {translate('app.takedown.space.action')}
        </Button>
      </Box>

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
        <Typography sx={{ py: 4, textAlign: 'center' }}>{translate(`app.takedown.none_${filter}`)}</Typography>
      )}

      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {strikes.map(strike => (
          <SurfaceCard key={strike.id}>
            <StrikeSummary strike={strike} author={strike.authorWebId ?? translate('app.strike.elsewhere')} />
            {strike.incomplete && (
              <Alert severity="warning" sx={{ mt: 1.5 }}>
                {translate('app.takedown.incomplete')}
              </Alert>
            )}
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mt: 1.5, '&:empty': { display: 'none' } }}>
              {strike.appeal && !strike.appeal.decision && (
                <>
                  <Button variant="outlined" onClick={() => openDecision(strike, true)}>
                    {translate('app.takedown.uphold')}
                  </Button>
                  <Button variant="outlined" color="error" onClick={() => openDecision(strike, false)}>
                    {translate('app.takedown.reject')}
                  </Button>
                </>
              )}
              {/* With an appeal waiting, the answer to it decides. */}
              {strike.target.space && strike.status === 'active' && !(strike.appeal && !strike.appeal.decision) && (
                <Button
                  variant="outlined"
                  disabled={showSpace.isLoading}
                  onClick={() => strike.target.space && showSpace.mutate(strike.target.space)}
                >
                  {translate('app.takedown.space.show')}
                </Button>
              )}
            </Box>
          </SurfaceCard>
        ))}
      </Box>

      <TakedownDialog kind={takingDown} onClose={() => setTakingDown(null)} onDone={refresh} />

      <Dialog
        open={deciding}
        onClose={() => !decide.isLoading && setDeciding(false)}
        aria-labelledby="appeal-title"
        aria-describedby="appeal-help"
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle id="appeal-title">
          {translate(decision?.uphold ? 'app.takedown.uphold_title' : 'app.takedown.reject_title')}
        </DialogTitle>
        <DialogContent>
          <DialogContentText id="appeal-help" sx={{ mb: 2 }}>
            {translate(`app.takedown.${outcome}_help`)}
          </DialogContentText>
          <TextField
            label={translate('app.takedown.note')}
            value={note}
            onChange={e => setNote(e.target.value)}
            inputProps={{ maxLength: 1000 }}
            multiline
            minRows={2}
            fullWidth
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDeciding(false)} disabled={decide.isLoading}>
            {translate('ra.action.cancel')}
          </Button>
          <Button
            variant="contained"
            color={decision?.uphold ? 'primary' : 'error'}
            disabled={decide.isLoading}
            onClick={() => decision && decide.mutate(decision)}
          >
            {translate(decision?.uphold ? 'app.takedown.uphold' : 'app.takedown.reject')}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
};

export default ProviderTakedownsPage;

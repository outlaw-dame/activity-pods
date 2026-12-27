import React, { useEffect, useState } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import { useMutation } from 'react-query';
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  MenuItem,
  Stack,
  TextField,
  Typography
} from '@mui/material';
import { REASON_TYPES, parsePostAddress, parseSpaceAddress } from '../../utils/moderationStrikes';
import { dashboardApi } from './dashboardApi';
import type { PostTarget, ProviderStrike } from '../../utils/moderationStrikes';

export interface ReportedPost {
  target: PostTarget;
  caseId: string;
  reasonType?: string;
}

interface TakedownDialogProps {
  /** Null while closed. */
  kind: 'post' | 'space' | null;
  /** The reported post to take down; without it, the moderator gives an address. */
  report?: ReportedPost | null;
  onClose: () => void;
  onDone: () => void;
}

const TakedownDialog = ({ kind, report, onClose, onDone }: TakedownDialogProps) => {
  const translate = useTranslate();
  const notify = useNotify();
  // Kept while the dialog closes, so its text doesn't change under the reader.
  const [shown, setShown] = useState<'post' | 'space'>('post');
  const [address, setAddress] = useState('');
  const [reasonType, setReasonType] = useState('other');
  const [reason, setReason] = useState('');
  const key = (name: string) => `app.takedown.${shown}.${name}`;

  const submit = useMutation<{ strike?: ProviderStrike }, Error, void>(
    async () => {
      const details = { reasonType, reason: reason.trim() || undefined };
      if (shown === 'space') {
        const space = parseSpaceAddress(address);
        if (!space) throw new Error(translate('app.takedown.space.invalid'));
        return dashboardApi.setSpaceTakedown({ space, hidden: true, ...details });
      }
      if (report) return dashboardApi.takeDownPost({ target: report.target, sourceCaseId: report.caseId, ...details });
      const typed = parsePostAddress(address);
      if ('error' in typed) throw new Error(translate(`app.takedown.post.${typed.error}`));
      if ('target' in typed) return dashboardApi.takeDownPost({ target: typed.target, ...details });
      const did = (await dashboardApi.resolveAtprotoHandle(typed.handle))?.data?.did;
      if (!did) throw new Error(translate('app.takedown.post.invalid'));
      return dashboardApi.takeDownPost({
        target: { atUri: `at://${did}/${typed.collection}/${typed.rkey}` },
        ...details
      });
    },
    {
      onSuccess: result => {
        notify(result?.strike?.incomplete ? 'app.takedown.incomplete' : key('done'), {
          type: result?.strike?.incomplete ? 'warning' : 'success'
        });
        onClose();
        onDone();
      }
    }
  );
  const { reset } = submit;

  useEffect(() => {
    if (!kind) return;
    setShown(kind);
    setAddress('');
    setReason('');
    setReasonType(REASON_TYPES.find(type => type === report?.reasonType) ?? 'other');
    reset();
  }, [kind, report, reset]);

  const reportedAddress = report && ('atUri' in report.target ? report.target.atUri : report.target.apObjectId);

  return (
    <Dialog
      open={kind !== null}
      onClose={() => !submit.isLoading && onClose()}
      aria-labelledby="takedown-title"
      aria-describedby="takedown-help"
      maxWidth="sm"
      fullWidth
    >
      <DialogTitle id="takedown-title">{translate(key('title'))}</DialogTitle>
      <DialogContent>
        <Stack spacing={2}>
          <DialogContentText id="takedown-help">{translate(key('help'))}</DialogContentText>
          {submit.error && <Alert severity="error">{submit.error.message}</Alert>}
          {shown === 'post' && report ? (
            <Typography sx={{ fontSize: 14, wordBreak: 'break-all' }}>{reportedAddress}</Typography>
          ) : (
            <TextField
              label={translate(key('address'))}
              helperText={translate(key('address_help'))}
              value={address}
              onChange={e => setAddress(e.target.value)}
              fullWidth
              autoFocus
            />
          )}
          <TextField
            select
            label={translate('app.takedown.reason_type')}
            value={reasonType}
            onChange={e => setReasonType(e.target.value)}
            fullWidth
          >
            {REASON_TYPES.map(type => (
              <MenuItem key={type} value={type}>
                {translate(`app.strike.reason.${type}`)}
              </MenuItem>
            ))}
          </TextField>
          <TextField
            label={translate('app.takedown.reason')}
            helperText={translate('app.takedown.reason_help')}
            value={reason}
            onChange={e => setReason(e.target.value)}
            inputProps={{ maxLength: 500 }}
            multiline
            minRows={2}
            fullWidth
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={submit.isLoading}>
          {translate('ra.action.cancel')}
        </Button>
        <Button
          variant="contained"
          color="error"
          disabled={submit.isLoading || !(address.trim() || (shown === 'post' && report))}
          onClick={() => submit.mutate()}
        >
          {translate(key('confirm'))}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

export default TakedownDialog;

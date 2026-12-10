import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useNotify, useTranslate } from 'react-admin';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  Card,
  Checkbox,
  CircularProgress,
  FormControlLabel,
  List,
  ListItem,
  ListItemText,
  TextField,
  Typography
} from '@mui/material';
import Header from '../../common/Header';
import { dashboardApi } from './dashboardApi';
import { confirmationPositions, generateRecoveryKey, recoveryKitText } from '../../utils/recoveryKit.mjs';

interface IdentityStatus {
  available: boolean;
  reason?: string;
  submissionEnabled?: boolean;
  did?: string;
  handle?: string | null;
  recoveryKey?: string | null;
  providerHasAuthority?: boolean;
  canAddRecoveryKey?: boolean;
  canReplaceRecoveryKey?: boolean;
  operations?: { cid: string; createdAt: string; signedBy: 'provider' | 'recovery-key' | 'other' }[];
  nullifiedOperations?: { cid: string; createdAt: string }[];
  drift?: { checkedAt: string; error?: string; differences: { code: string }[] } | null;
  pendingUpdate?: { pending?: { attempts?: number } | null } | null;
}

interface Notice {
  id: string;
  at: string;
  title: string;
  message: string;
  status: 'confirmed' | 'failed';
}

interface Kit {
  didKey: string;
  privateKeyMultibase: string;
  createdAt: string;
}

const escapeHtml = (text: string) =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const RecoveryKeyPage = () => {
  useCheckAuthenticated();
  const translate = useTranslate();
  const notify = useNotify();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const onboarding = searchParams.get('onboarding') === '1';
  const [status, setStatus] = useState<IdentityStatus | null>(null);
  const [notices, setNotices] = useState<Notice[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  // The private key lives only in this component's state, until the key is added or the user leaves the page.
  const [kit, setKit] = useState<Kit | null>(null);
  const [saved, setSaved] = useState(false);
  const [typed, setTyped] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [nextStatus, nextNotices] = await Promise.all([
        dashboardApi.getAtprotoIdentityStatus(),
        dashboardApi.listAtprotoIdentityNotices().catch(() => ({ notices: [] }))
      ]);
      setStatus(nextStatus);
      setNotices(nextNotices?.notices || []);
      setLoadError(null);
    } catch (error: any) {
      setLoadError(error?.message || String(error));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const replacing = Boolean(status?.recoveryKey);
  const confirmation = useMemo(() => (kit ? confirmationPositions(kit.privateKeyMultibase) : null), [kit]);
  const kitText = useMemo(
    () => (kit && status?.did ? recoveryKitText({ did: status.did, ...kit }) : ''),
    [kit, status?.did]
  );

  const createKey = useCallback(async () => {
    try {
      setKit(await generateRecoveryKey());
      setSaved(false);
      setTyped('');
    } catch (error: any) {
      notify(error?.message || String(error), { type: 'error' });
    }
  }, [notify]);

  const download = useCallback(() => {
    if (!kit || !status?.did) return;
    const blob = new Blob([kitText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `atproto-recovery-kit-${status.did.replace(/[^a-z0-9]/gi, '-')}.txt`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, [kit, kitText, status?.did]);

  const print = useCallback(() => {
    const view = window.open('', '_blank', 'width=800,height=900');
    if (!view) {
      notify('app.recovery_key.print_blocked', { type: 'warning' });
      return;
    }
    view.document.write(
      `<!doctype html><html><head><title>Recovery kit</title><style>body{font:14px/1.5 monospace;margin:2em;}pre{white-space:pre-wrap;word-break:break-all;}</style></head><body><pre>${escapeHtml(kitText)}</pre></body></html>`
    );
    view.document.close();
    view.focus();
    view.print();
  }, [kitText, notify]);

  const confirmed =
    Boolean(kit && confirmation) && saved && typed.trim() === confirmation?.expected && (!replacing || password);

  const addKey = useCallback(async () => {
    if (!kit) return;
    setBusy(true);
    try {
      const result = await dashboardApi.setAtprotoRecoveryKey(kit.didKey, replacing ? password : undefined);
      setKit(null);
      setPassword('');
      setTyped('');
      notify(result?.status === 'confirmed' ? 'app.recovery_key.added' : 'app.recovery_key.submitted', {
        type: result?.status === 'failed' ? 'error' : 'success'
      });
      await load();
    } catch (error: any) {
      notify(error?.message || String(error), { type: 'error' });
    } finally {
      setBusy(false);
    }
  }, [kit, load, notify, password, replacing]);

  const continueOnboarding = () => navigate('/');

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" sx={{ mt: 2 }}>
        {translate('app.recovery_key.title')}
      </Typography>
      <Box mt={1}>
        <Card sx={{ padding: 2 }}>
          {onboarding && (
            <Alert severity="info" sx={{ mb: 2 }}>
              {translate('app.recovery_key.onboarding')}
            </Alert>
          )}
          <Typography variant="body1">{translate('app.recovery_key.intro')}</Typography>
          <Alert severity="warning" sx={{ mt: 2 }}>
            {translate('app.recovery_key.loss_warning')}
          </Alert>

          {loadError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {translate('app.recovery_key.load_failed', { error: loadError })}
            </Alert>
          )}

          {!status && !loadError && <CircularProgress sx={{ mt: 2 }} size={24} />}

          {status && !status.available && (
            <Alert severity="info" sx={{ mt: 2 }}>
              {translate('app.recovery_key.no_identity')}
            </Alert>
          )}

          {status?.available && (
            <>
              <Typography variant="subtitle2" sx={{ mt: 2 }}>
                {translate('app.recovery_key.identity')}
              </Typography>
              <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                {status.did}
                {status.handle ? ` (@${status.handle})` : ''}
              </Typography>

              <Typography variant="subtitle2" sx={{ mt: 2 }}>
                {translate('app.recovery_key.current')}
              </Typography>
              <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                {status.recoveryKey || translate('app.recovery_key.none')}
              </Typography>

              {status.drift && (
                <Alert severity="warning" sx={{ mt: 2 }}>
                  {translate('app.recovery_key.drift', {
                    codes: status.drift.error || status.drift.differences.map(item => item.code).join(', ')
                  })}
                </Alert>
              )}
              {status.pendingUpdate?.pending && (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {translate('app.recovery_key.pending')}
                </Alert>
              )}
              {!status.providerHasAuthority && (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {translate('app.recovery_key.provider_has_no_authority')}
                </Alert>
              )}

              {!kit && (status.canAddRecoveryKey || status.canReplaceRecoveryKey) && (
                <Box mt={2} display="flex" gap={1} flexWrap="wrap">
                  <Button variant="contained" onClick={createKey} disabled={status.submissionEnabled === false}>
                    {translate(replacing ? 'app.recovery_key.replace' : 'app.recovery_key.create')}
                  </Button>
                  {onboarding && (
                    <Button variant="outlined" onClick={continueOnboarding}>
                      {translate('app.recovery_key.later')}
                    </Button>
                  )}
                </Box>
              )}

              {kit && confirmation && (
                <Box mt={3}>
                  <Typography variant="h6">{translate('app.recovery_key.kit_title')}</Typography>
                  <Alert severity="error" sx={{ mt: 1 }}>
                    {translate('app.recovery_key.kit_once')}
                  </Alert>
                  <Box
                    component="pre"
                    sx={{
                      mt: 2,
                      p: 2,
                      bgcolor: 'grey.100',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-all',
                      fontSize: 13
                    }}
                  >
                    {kitText}
                  </Box>
                  <Box mt={1} display="flex" gap={1} flexWrap="wrap">
                    <Button variant="outlined" onClick={download}>
                      {translate('app.recovery_key.download')}
                    </Button>
                    <Button variant="outlined" onClick={print}>
                      {translate('app.recovery_key.print')}
                    </Button>
                  </Box>
                  <FormControlLabel
                    sx={{ mt: 2 }}
                    control={<Checkbox checked={saved} onChange={event => setSaved(event.target.checked)} />}
                    label={translate('app.recovery_key.saved_checkbox')}
                  />
                  <TextField
                    fullWidth
                    sx={{ mt: 1 }}
                    autoComplete="off"
                    label={translate('app.recovery_key.confirm_label', {
                      start: confirmation.start,
                      end: confirmation.end
                    })}
                    value={typed}
                    onChange={event => setTyped(event.target.value)}
                  />
                  {replacing && (
                    <TextField
                      fullWidth
                      sx={{ mt: 2 }}
                      type="password"
                      autoComplete="current-password"
                      label={translate('app.recovery_key.password')}
                      helperText={translate('app.recovery_key.password_help')}
                      value={password}
                      onChange={event => setPassword(event.target.value)}
                    />
                  )}
                  <Box mt={2} display="flex" gap={1} flexWrap="wrap">
                    <Button
                      variant="contained"
                      onClick={addKey}
                      disabled={!confirmed || busy}
                      endIcon={busy && <CircularProgress size={16} />}
                    >
                      {translate(replacing ? 'app.recovery_key.confirm_replace' : 'app.recovery_key.confirm_add')}
                    </Button>
                    <Button variant="text" onClick={() => setKit(null)} disabled={busy}>
                      {translate('ra.action.cancel')}
                    </Button>
                  </Box>
                </Box>
              )}

              {onboarding && status.recoveryKey && (
                <Box mt={2}>
                  <Button variant="contained" onClick={continueOnboarding}>
                    {translate('app.recovery_key.continue')}
                  </Button>
                </Box>
              )}

              {(status.operations?.length || 0) > 0 && (
                <>
                  <Typography variant="subtitle2" sx={{ mt: 3 }}>
                    {translate('app.recovery_key.history')}
                  </Typography>
                  <List dense>
                    {status.operations!.map(op => (
                      <ListItem key={op.cid}>
                        <ListItemText
                          primary={translate(`app.recovery_key.signed_by_${op.signedBy.replace('-', '_')}`)}
                          secondary={`${new Date(op.createdAt).toLocaleString()} · ${op.cid}`}
                          secondaryTypographyProps={{ sx: { wordBreak: 'break-all' } }}
                        />
                      </ListItem>
                    ))}
                  </List>
                </>
              )}
            </>
          )}

          {status && !status.available && onboarding && (
            <Box mt={2}>
              <Button variant="contained" onClick={continueOnboarding}>
                {translate('app.recovery_key.continue')}
              </Button>
            </Box>
          )}

          {notices.length > 0 && (
            <>
              <Typography variant="subtitle2" sx={{ mt: 3 }}>
                {translate('app.recovery_key.notices')}
              </Typography>
              <List dense>
                {notices.map(notice => (
                  <ListItem key={notice.id}>
                    <ListItemText
                      primary={`${notice.title} (${new Date(notice.at).toLocaleString()})`}
                      secondary={notice.message}
                    />
                  </ListItem>
                ))}
              </List>
            </>
          )}
        </Card>
      </Box>
    </>
  );
};

export default RecoveryKeyPage;

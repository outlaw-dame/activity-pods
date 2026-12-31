import React, { useCallback, useEffect, useState } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useTranslate } from 'react-admin';
import { Alert, Box, Card, CircularProgress, Link, List, ListItem, ListItemText, Typography } from '@mui/material';
import Header from '../../common/Header';
import HandleCard from './HandleCard';
import { dashboardApi } from './dashboardApi';

// Read only: a rotation key of the user's own is added with standard ATProto tools (goat, plc-touch) through
// com.atproto.identity.requestPlcOperationSignature / signPlcOperation / submitPlcOperation, as on Bluesky. This page
// never makes or handles a key.

const ACCOUNT_RECOVERY_GUIDE = 'https://atproto.com/guides/account-recovery';

interface IdentityStatus {
  available: boolean;
  reason?: string;
  submissionEnabled?: boolean;
  did?: string;
  handle?: string | null;
  pdsEndpoint?: string | null;
  rotationKeys?: { didKey: string; holder: 'provider' | 'other'; ranksAboveProvider?: boolean }[];
  providerHasAuthority?: boolean;
  operations?: { cid: string; createdAt: string; signedBy: 'provider' | 'other' }[];
  nullifiedOperations?: { cid: string; createdAt: string }[];
  drift?: { checkedAt: string; error?: string; differences: { code: string }[] } | null;
  pendingUpdate?: { pending?: { attempts?: number } | null } | null;
}

interface Notice {
  id: string;
  at: string;
  title: string;
  message: string;
  status: 'confirmed' | 'failed' | 'signed';
}

const IdentityPage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const [status, setStatus] = useState<IdentityStatus | null>(null);
  const [notices, setNotices] = useState<Notice[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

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

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" sx={{ mt: 2 }}>
        {translate('app.atproto_identity.title')}
      </Typography>
      <HandleCard onChanged={load} />
      <Box mt={1}>
        <Card sx={{ padding: 2 }}>
          <Typography variant="body1">{translate('app.atproto_identity.intro')}</Typography>
          <Typography variant="body2" sx={{ mt: 1 }}>
            {translate('app.atproto_identity.recovery_key_hint')}{' '}
            <Link href={ACCOUNT_RECOVERY_GUIDE} target="_blank" rel="noopener noreferrer">
              {translate('app.atproto_identity.recovery_key_guide')}
            </Link>
          </Typography>

          {loadError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {translate('app.atproto_identity.load_failed', { error: loadError })}
            </Alert>
          )}

          {!status && !loadError && <CircularProgress sx={{ mt: 2 }} size={24} />}

          {status && !status.available && (
            <Alert severity="info" sx={{ mt: 2 }}>
              {translate('app.atproto_identity.no_identity')}
            </Alert>
          )}

          {status?.available && (
            <>
              <Typography variant="subtitle2" sx={{ mt: 2 }}>
                {translate('app.atproto_identity.identity')}
              </Typography>
              <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                {status.did}
                {status.handle ? ` (@${status.handle})` : ''}
              </Typography>

              {status.drift && (
                <Alert severity="warning" sx={{ mt: 2 }}>
                  {translate('app.atproto_identity.drift', {
                    codes: status.drift.error || status.drift.differences.map(item => item.code).join(', ')
                  })}
                </Alert>
              )}
              {status.pendingUpdate?.pending && (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {translate('app.atproto_identity.pending')}
                </Alert>
              )}
              {!status.providerHasAuthority && (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {translate('app.atproto_identity.provider_has_no_authority')}
                </Alert>
              )}

              <Typography variant="subtitle2" sx={{ mt: 3 }}>
                {translate('app.atproto_identity.rotation_keys')}
              </Typography>
              <List dense>
                {(status.rotationKeys || []).map(key => (
                  <ListItem key={key.didKey}>
                    <ListItemText
                      primary={translate(
                        key.holder === 'provider'
                          ? 'app.atproto_identity.key_provider'
                          : key.ranksAboveProvider
                            ? 'app.atproto_identity.key_other_above'
                            : 'app.atproto_identity.key_other'
                      )}
                      secondary={key.didKey}
                      secondaryTypographyProps={{ sx: { wordBreak: 'break-all' } }}
                    />
                  </ListItem>
                ))}
              </List>

              {(status.operations?.length || 0) > 0 && (
                <>
                  <Typography variant="subtitle2" sx={{ mt: 2 }}>
                    {translate('app.atproto_identity.history')}
                  </Typography>
                  <List dense>
                    {status.operations!.map(op => (
                      <ListItem key={op.cid}>
                        <ListItemText
                          primary={translate(`app.atproto_identity.signed_by_${op.signedBy}`)}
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

          {notices.length > 0 && (
            <>
              <Typography variant="subtitle2" sx={{ mt: 3 }}>
                {translate('app.atproto_identity.notices')}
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

export default IdentityPage;

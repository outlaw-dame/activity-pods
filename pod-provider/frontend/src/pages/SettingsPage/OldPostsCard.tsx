/** Settings > Move an account here: brings the public posts of an old fediverse account to this profile. */
import React, { useCallback, useEffect, useState } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import { Alert, Box, Button, Card, LinearProgress, Typography } from '@mui/material';
import { dashboardApi } from './dashboardApi';

const LOOK_AGAIN_MS = 5000;

interface Import {
  account: string;
  state: 'reading' | 'adding' | 'done' | 'stopped' | 'failed';
  reason: string | null;
  found: number;
  added: number;
  leftOut: number;
}

const isRunning = (item?: Import) => item?.state === 'reading' || item?.state === 'adding';

const OldPostsCard = ({ accounts }: { accounts: string[] }) => {
  const translate = useTranslate();
  const notify = useNotify();
  const [imports, setImports] = useState<Import[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [notProven, setNotProven] = useState(false);

  const load = useCallback(async () => {
    try {
      setImports(((await dashboardApi.getOldPostImports()) as { imports: Import[] }).imports);
    } catch (_error) {
      // Not offered here: the card stays away. While one runs, the last numbers stay.
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const running = Boolean(imports?.some(isRunning));
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(load, LOOK_AGAIN_MS);
    return () => clearInterval(timer);
  }, [running, load]);

  const act = useCallback(
    async (action: (account: string) => Promise<unknown>, account: string) => {
      setBusy(true);
      setNotProven(false);
      try {
        await action(account);
        await load();
      } catch (error: any) {
        if (error?.status === 409) setNotProven(true);
        else notify(error?.message || String(error), { type: 'error' });
      } finally {
        setBusy(false);
      }
    },
    [load, notify]
  );

  const fediverse = accounts.filter(account => account.startsWith('https://'));
  if (!imports || fediverse.length === 0) return null;

  return (
    <Box mt={2}>
      <Card sx={{ padding: 2 }}>
        <Typography variant="h6" component="h2">
          {translate('app.old_posts.title')}
        </Typography>
        <Typography variant="body1">{translate('app.old_posts.intro')}</Typography>
        {notProven && (
          <Alert severity="info" sx={{ mt: 1 }}>
            {translate('app.old_posts.not_proven')}
          </Alert>
        )}
        {fediverse.map(account => {
          const item = imports.find(candidate => candidate.account === account);
          const { found = 0, added = 0, leftOut = 0 } = item ?? {};
          return (
            <Box key={account} sx={{ mt: 2 }}>
              <Typography variant="subtitle2" sx={{ wordBreak: 'break-all' }}>
                {account}
              </Typography>
              {item && (
                <Box role="status">
                  <Typography variant="body2">
                    {translate(
                      item.state === 'failed' && item.reason === 'not-proven'
                        ? 'app.old_posts.not_proven'
                        : `app.old_posts.${item.state}`,
                      { found, added }
                    )}
                  </Typography>
                  {leftOut > 0 && !isRunning(item) && (
                    <Typography variant="body2" color="text.secondary">
                      {translate('app.old_posts.left_out', { count: leftOut })}
                    </Typography>
                  )}
                </Box>
              )}
              {item && isRunning(item) && (
                <LinearProgress
                  sx={{ mt: 1 }}
                  aria-label={account}
                  {...(item.state === 'adding' && found > 0
                    ? { variant: 'determinate' as const, value: Math.round((100 * (added + leftOut)) / found) }
                    : {})}
                />
              )}
              <Button
                variant={item ? 'outlined' : 'contained'}
                disabled={busy}
                sx={{ mt: 1 }}
                onClick={() =>
                  act(isRunning(item) ? dashboardApi.stopOldPostImport : dashboardApi.startOldPostImport, account)
                }
              >
                {translate(`app.old_posts.${isRunning(item) ? 'stop' : item ? 'again' : 'start'}`)}
              </Button>
            </Box>
          );
        })}
      </Card>
    </Box>
  );
};

export default OldPostsCard;

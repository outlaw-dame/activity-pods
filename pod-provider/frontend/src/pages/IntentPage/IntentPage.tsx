import React, { useMemo, useState } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import { useOutbox } from '@semapps/activitypub-components';
import { Alert, Box, Button, Card, CardActions, CardContent, Divider, Stack, Typography } from '@mui/material';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import BlockAnonymous from '../../common/BlockAnonymous';
import { resolveFollowIntentTarget } from './intentApi';
import { buildIntentActivity, getWorkflowAction, parseIntentSearch } from './intentUtils';
import type { IntentParams, WorkflowAction } from './intentUtils';

const DISPLAY_KEYS = [
  'object',
  'type',
  'name',
  'summary',
  'content',
  'attachment',
  'tag',
  'startTime',
  'endTime',
  'describes'
];

const TITLES: Record<string, string> = {
  Follow: 'app.intent.follow_title',
  Announce: 'app.intent.announce_title',
  Create: 'app.intent.create_title',
  Object: 'app.intent.object_title'
};

interface IntentSummaryProps {
  type: string;
  params: IntentParams;
}

function IntentSummary({ type, params }: IntentSummaryProps) {
  const translate = useTranslate();
  return (
    <Stack spacing={1.25}>
      <Typography variant="h5">{translate(TITLES[type] || 'app.intent.default_title')}</Typography>
      <Typography color="text.secondary">{translate('app.intent.explanation')}</Typography>
      <Divider />
      {DISPLAY_KEYS.filter(key => params[key] !== undefined).map(key => (
        <Box key={key}>
          <Typography variant="caption" color="text.secondary">
            {key}
          </Typography>
          <Typography sx={{ overflowWrap: 'anywhere', whiteSpace: key === 'content' ? 'pre-wrap' : 'normal' }}>
            {params[key]}
          </Typography>
        </Box>
      ))}
    </Stack>
  );
}

const IntentPage = () => {
  const { intentType = '' } = useParams();
  const type = intentType.charAt(0).toUpperCase() + intentType.slice(1).toLowerCase();
  const [searchParams] = useSearchParams();
  const parsed = useMemo(() => parseIntentSearch(type, searchParams), [type, searchParams]);
  const outbox = useOutbox();
  const translate = useTranslate();
  const notify = useNotify();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [workflow, setWorkflow] = useState<WorkflowAction | null>(null);
  const [completed, setCompleted] = useState(false);

  const applyWorkflow = (outcome: 'success' | 'cancel') => {
    if (!parsed.ok) return;
    const action = getWorkflowAction(parsed.params, outcome);
    if (action.kind === 'close') {
      window.close();
      if (!window.closed) navigate('/network', { replace: true });
      return;
    }
    if (action.kind === 'confirm-navigation') {
      setWorkflow(action);
      return;
    }
    navigate('/network', { replace: true });
  };

  const confirm = async () => {
    if (!parsed.ok) return;
    setBusy(true);
    try {
      if (type === 'Object') {
        setCompleted(true);
        setWorkflow({ kind: 'confirm-navigation', target: parsed.params.object });
        return;
      }

      // Resolve followable resources only after explicit user confirmation. The
      // original resource remains the Follow object; the resolver supplies the
      // actor URI SemApps needs in `to` for remote recipient discovery.
      const followRecipient = type === 'Follow' ? await resolveFollowIntentTarget(parsed.params.object) : undefined;
      const activity = buildIntentActivity(type, parsed.params, outbox.owner, { followRecipient });
      // buildIntentActivity only gives null for an Object intent, which returned above.
      await outbox.post(activity!);
      setCompleted(true);
      notify(translate('app.intent.sent', { type }), { type: 'success' });
      applyWorkflow('success');
    } catch (error) {
      notify(error instanceof Error ? error.message : String(error), { type: 'error' });
    } finally {
      setBusy(false);
    }
  };

  if (!parsed.ok) {
    return (
      <BlockAnonymous>
        <Box sx={{ maxWidth: 720, mx: 'auto', mt: 6, px: 2 }}>
          <Alert severity="error">{parsed.error}</Alert>
          <Button sx={{ mt: 2 }} onClick={() => navigate('/network', { replace: true })}>
            {translate('app.intent.return_to_network')}
          </Button>
        </Box>
      </BlockAnonymous>
    );
  }

  return (
    <BlockAnonymous>
      <Box sx={{ maxWidth: 720, mx: 'auto', mt: 6, px: 2 }}>
        <Card>
          <CardContent>
            <IntentSummary type={type} params={parsed.params} />
            {completed && type !== 'Object' && (
              <Alert severity="success" sx={{ mt: 2 }}>
                {translate('app.intent.submitted')}
              </Alert>
            )}
            {workflow?.kind === 'confirm-navigation' && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                <Typography sx={{ mb: 1 }}>{translate('app.intent.verify_address')}</Typography>
                <Typography sx={{ overflowWrap: 'anywhere', fontFamily: 'monospace', fontSize: '0.875rem' }}>
                  {workflow.target}
                </Typography>
              </Alert>
            )}
          </CardContent>
          <CardActions sx={{ justifyContent: 'flex-end', px: 2, pb: 2 }}>
            {workflow?.kind === 'confirm-navigation' ? (
              <>
                <Button onClick={() => navigate('/network', { replace: true })}>{translate('app.intent.stay')}</Button>
                <Button variant="contained" onClick={() => window.location.assign(workflow.target)}>
                  {translate('app.intent.continue_to_site')}
                </Button>
              </>
            ) : (
              <>
                <Button disabled={busy} onClick={() => applyWorkflow('cancel')}>
                  {translate('app.intent.cancel')}
                </Button>
                <Button disabled={busy || completed} variant="contained" onClick={confirm}>
                  {type === 'Object'
                    ? translate('app.intent.continue')
                    : busy
                      ? translate('app.intent.sending')
                      : translate('app.intent.confirm')}
                </Button>
              </>
            )}
          </CardActions>
        </Card>
      </Box>
    </BlockAnonymous>
  );
};

export default IntentPage;

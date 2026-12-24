import AddIcon from '@mui/icons-material/Add';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import DeleteIcon from '@mui/icons-material/Delete';
import EditIcon from '@mui/icons-material/Edit';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  IconButton,
  List,
  ListItem,
  ListItemSecondaryAction,
  ListItemText,
  MenuItem,
  Paper,
  Select,
  Stack,
  TextField,
  Typography
} from '@mui/material';
import copy from 'copy-to-clipboard';
import React, { useCallback, useEffect, useState } from 'react';
import { useNotify } from 'react-admin';
import { dashboardApi } from './dashboardApi';

// Named moderation lists (services/moderation-lists.service.mts): Bluesky-style lists of accounts on either
// protocol, public on both (a Collection over ActivityPub, an app.bsky.graph.list on Bluesky). A list is not a mute
// or a block by itself: whoever uses it, the owner included, subscribes to it as one or the other.

type Use = 'mute' | 'block';

type ModerationList = {
  id: string;
  uri: string;
  name: string;
  description: string | null;
  atprotoUri: string | null;
  memberCount: number;
  activitypubCount: number;
  atprotoCount: number;
};

type ListMember = { subjectCanonicalId: string; subjectProtocol: 'activitypub' | 'atproto' };

type Subscription = {
  resourceUri: string;
  as: Use;
  list: string;
  protocol: string;
  name: string | null;
  enforcement?: string;
};

type ListDialog = { mode: 'create' } | { mode: 'edit'; list: ModerationList } | null;

const USE_LABELS: Record<Use, string> = { mute: 'Muted', block: 'Blocked' };

const errorText = (e: any, fallback: string): string => (typeof e?.message === 'string' && e.message) || fallback;

function ListMembers({ list, onChanged }: { list: ModerationList; onChanged: () => void }) {
  const notify = useNotify();
  const [members, setMembers] = useState<ListMember[] | null>(null);
  const [draft, setDraft] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const result = await dashboardApi.getModerationList(list.id);
      setMembers((result?.data?.members || []) as ListMember[]);
    } catch (e: any) {
      setError(errorText(e, 'Failed to load the members.'));
    }
  }, [list.id]);

  useEffect(() => {
    load();
  }, [load]);

  const change = async (run: () => Promise<unknown>, done: string) => {
    setSaving(true);
    setError(null);
    try {
      await run();
      notify(done, { type: 'success' });
      await load();
      onChanged();
      return true;
    } catch (e: any) {
      setError(errorText(e, 'Failed to update the list.'));
      return false;
    } finally {
      setSaving(false);
    }
  };

  const add = async () => {
    const values = draft
      .split(/[\s,]+/u)
      .map(value => value.trim())
      .filter(Boolean);
    if (values.length === 0) return;
    if (await change(() => dashboardApi.addModerationListMembers(list.id, values), 'Added to the list.')) setDraft('');
  };

  return (
    <Stack spacing={1.5}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5}>
        <TextField
          size="small"
          label="Add accounts"
          value={draft}
          onChange={event => setDraft(event.target.value)}
          onKeyDown={event => event.key === 'Enter' && void add()}
          sx={{ flex: 1 }}
          helperText="@user@example.org, https://example.org/users/alice, alice.bsky.social or did:plc:… (several separated by spaces)"
        />
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          disabled={saving || !draft.trim()}
          onClick={() => void add()}
        >
          Add
        </Button>
      </Stack>
      {error && <Alert severity="error">{error}</Alert>}
      {members === null && !error && <CircularProgress size={20} />}
      {members !== null && members.length === 0 && (
        <Typography variant="body2" color="text.secondary">
          No accounts on this list yet.
        </Typography>
      )}
      {members !== null && members.length > 0 && (
        <List disablePadding>
          {members.map(member => (
            <ListItem key={member.subjectCanonicalId} divider sx={{ py: 1 }}>
              <ListItemText
                primary={
                  <Typography fontFamily="monospace" variant="body2">
                    {member.subjectCanonicalId}
                  </Typography>
                }
                secondary={member.subjectProtocol === 'atproto' ? 'ATProto/Bluesky' : 'ActivityPub'}
              />
              <ListItemSecondaryAction>
                <IconButton
                  edge="end"
                  size="small"
                  disabled={saving}
                  aria-label="remove from list"
                  onClick={() =>
                    void change(
                      () => dashboardApi.removeModerationListMembers(list.id, [member.subjectCanonicalId]),
                      'Removed from the list.'
                    )
                  }
                >
                  <DeleteIcon fontSize="small" />
                </IconButton>
              </ListItemSecondaryAction>
            </ListItem>
          ))}
        </List>
      )}
    </Stack>
  );
}

const NamedModerationListsPanel = () => {
  const notify = useNotify();
  const [lists, setLists] = useState<ModerationList[]>([]);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<ListDialog>(null);
  const [dialogName, setDialogName] = useState('');
  const [dialogDescription, setDialogDescription] = useState('');
  const [pendingDelete, setPendingDelete] = useState<ModerationList | null>(null);
  const [subscribeAddress, setSubscribeAddress] = useState('');
  const [subscribeUse, setSubscribeUse] = useState<Use>('mute');

  const load = useCallback(async () => {
    setError(null);
    try {
      const [listsResult, subscriptionsResult] = await Promise.all([
        dashboardApi.listModerationLists(),
        dashboardApi.listModerationListSubscriptions()
      ]);
      setLists((listsResult?.data || []) as ModerationList[]);
      setSubscriptions((subscriptionsResult?.data || []) as Subscription[]);
    } catch (e: any) {
      setError(errorText(e, 'Failed to load moderation lists.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const run = async (task: () => Promise<unknown>, done: string) => {
    setSaving(true);
    setError(null);
    try {
      await task();
      notify(done, { type: 'success' });
      await load();
      return true;
    } catch (e: any) {
      setError(errorText(e, 'Failed to update moderation lists.'));
      return false;
    } finally {
      setSaving(false);
    }
  };

  const openDialog = (next: ListDialog) => {
    setDialog(next);
    setDialogName(next?.mode === 'edit' ? next.list.name : '');
    setDialogDescription(next?.mode === 'edit' ? next.list.description || '' : '');
  };

  const saveDialog = async () => {
    if (!dialog) return;
    const data = { name: dialogName, description: dialogDescription.trim() ? dialogDescription : null };
    const ok =
      dialog.mode === 'create'
        ? await run(() => dashboardApi.createModerationList(data), 'Moderation list created.')
        : await run(() => dashboardApi.updateModerationList(dialog.list.id, data), 'Moderation list updated.');
    if (ok) setDialog(null);
  };

  const subscriptionsOf = (address: string) => subscriptions.filter(subscription => subscription.list === address);

  const toggleUse = (list: ModerationList, use: Use) => {
    const existing = subscriptionsOf(list.uri).find(subscription => subscription.as === use);
    return existing
      ? run(
          () => dashboardApi.unsubscribeModerationList({ resourceUri: existing.resourceUri, as: use }),
          use === 'mute' ? 'You no longer mute this list.' : 'You no longer block this list.'
        )
      : run(
          () => dashboardApi.subscribeModerationList(list.uri, use),
          use === 'mute' ? 'Everyone on this list is muted.' : 'Everyone on this list is blocked.'
        );
  };

  const subscribe = async () => {
    const address = subscribeAddress.trim();
    if (!address) return;
    const ok = await run(
      () => dashboardApi.subscribeModerationList(address, subscribeUse),
      subscribeUse === 'mute' ? 'List muted.' : 'List blocked.'
    );
    if (ok) setSubscribeAddress('');
  };

  const ownUris = new Set(lists.map(list => list.uri));
  const otherSubscriptions = subscriptions.filter(subscription => !ownUris.has(subscription.list));

  return (
    <Stack spacing={3} mt={3}>
      {error && <Alert severity="error">{error}</Alert>}

      <Paper variant="outlined" sx={{ p: 2.5 }}>
        <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" spacing={1.5} mb={1}>
          <Box>
            <Typography variant="h6">My moderation lists</Typography>
            <Typography variant="body2" color="text.secondary">
              Named lists of accounts on ActivityPub and Bluesky, as on Bluesky. Lists are public: anyone can read them,
              and others can mute or block everyone on them. Choose for yourself whether to mute or block each list.
            </Typography>
          </Box>
          <Button
            variant="contained"
            startIcon={<AddIcon />}
            sx={{ alignSelf: { xs: 'stretch', sm: 'flex-start' }, whiteSpace: 'nowrap' }}
            onClick={() => openDialog({ mode: 'create' })}
          >
            New list
          </Button>
        </Stack>

        {loading && <CircularProgress size={20} sx={{ mt: 2 }} />}
        {!loading && lists.length === 0 && (
          <Typography variant="body2" color="text.secondary" mt={2}>
            You have no moderation lists yet.
          </Typography>
        )}

        <Box mt={2}>
          {lists.map(list => {
            const uses = subscriptionsOf(list.uri).map(subscription => subscription.as);
            return (
              <Accordion key={list.id} disableGutters variant="outlined" TransitionProps={{ unmountOnExit: true }}>
                <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                  <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                    <Typography fontWeight={600}>{list.name}</Typography>
                    <Chip
                      size="small"
                      variant="outlined"
                      label={`${list.memberCount} ${list.memberCount === 1 ? 'account' : 'accounts'}`}
                    />
                    {(['mute', 'block'] as Use[])
                      .filter(use => uses.includes(use))
                      .map(use => (
                        <Chip
                          key={use}
                          size="small"
                          color={use === 'block' ? 'warning' : 'default'}
                          label={USE_LABELS[use]}
                        />
                      ))}
                    {list.atprotoUri && <Chip size="small" variant="outlined" label="On Bluesky" />}
                  </Stack>
                </AccordionSummary>
                <AccordionDetails>
                  <Stack spacing={2}>
                    {list.description && (
                      <Typography variant="body2" color="text.secondary" sx={{ whiteSpace: 'pre-line' }}>
                        {list.description}
                      </Typography>
                    )}
                    <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} flexWrap="wrap" useFlexGap>
                      <Button
                        size="small"
                        variant={uses.includes('mute') ? 'contained' : 'outlined'}
                        disabled={saving}
                        onClick={() => void toggleUse(list, 'mute')}
                      >
                        {uses.includes('mute') ? 'Unmute list' : 'Mute list'}
                      </Button>
                      <Button
                        size="small"
                        color="warning"
                        variant={uses.includes('block') ? 'contained' : 'outlined'}
                        disabled={saving}
                        onClick={() => void toggleUse(list, 'block')}
                      >
                        {uses.includes('block') ? 'Unblock list' : 'Block list'}
                      </Button>
                      <Button
                        size="small"
                        startIcon={<ContentCopyIcon />}
                        onClick={() => {
                          copy(list.uri);
                          notify('List address copied.', { type: 'success' });
                        }}
                      >
                        Copy ActivityPub address
                      </Button>
                      {list.atprotoUri && (
                        <Button
                          size="small"
                          startIcon={<ContentCopyIcon />}
                          onClick={() => {
                            copy(list.atprotoUri!);
                            notify('Bluesky list address copied.', { type: 'success' });
                          }}
                        >
                          Copy Bluesky address
                        </Button>
                      )}
                      <Button size="small" startIcon={<EditIcon />} onClick={() => openDialog({ mode: 'edit', list })}>
                        Rename
                      </Button>
                      <Button
                        size="small"
                        color="error"
                        startIcon={<DeleteIcon />}
                        onClick={() => setPendingDelete(list)}
                      >
                        Delete
                      </Button>
                    </Stack>
                    <ListMembers list={list} onChanged={() => void load()} />
                  </Stack>
                </AccordionDetails>
              </Accordion>
            );
          })}
        </Box>
      </Paper>

      <Paper variant="outlined" sx={{ p: 2.5 }}>
        <Typography variant="h6" gutterBottom>
          Lists you subscribe to
        </Typography>
        <Typography variant="body2" color="text.secondary" mb={2}>
          Mute or block everyone on someone else&apos;s list: a Bluesky moderation list (a bsky.app list link or its
          at:// address) or an ActivityPub list (its https address). The list keeps changing as its owner changes it. A
          Bluesky list you block is blocked on Bluesky too.
        </Typography>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} mb={2}>
          <TextField
            size="small"
            label="List address"
            value={subscribeAddress}
            onChange={event => setSubscribeAddress(event.target.value)}
            onKeyDown={event => event.key === 'Enter' && void subscribe()}
            sx={{ flex: 1 }}
            helperText="https://bsky.app/profile/…/lists/…, at://did:plc:…/app.bsky.graph.list/… or https://example.org/…"
          />
          <FormControl size="small" sx={{ minWidth: 140 }}>
            <Select value={subscribeUse} onChange={event => setSubscribeUse(event.target.value as Use)}>
              <MenuItem value="mute">Mute</MenuItem>
              <MenuItem value="block">Block</MenuItem>
            </Select>
          </FormControl>
          <Button variant="contained" disabled={saving || !subscribeAddress.trim()} onClick={() => void subscribe()}>
            Subscribe
          </Button>
        </Stack>
        {!loading && otherSubscriptions.length === 0 && (
          <Typography variant="body2" color="text.secondary">
            You don&apos;t subscribe to anyone else&apos;s list.
          </Typography>
        )}
        {otherSubscriptions.length > 0 && (
          <List disablePadding>
            {otherSubscriptions.map(subscription => (
              <ListItem key={subscription.resourceUri} divider sx={{ py: 1 }}>
                <ListItemText
                  primary={
                    <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                      {subscription.name ? `${subscription.name} (${subscription.list})` : subscription.list}
                    </Typography>
                  }
                  secondary={
                    <Stack direction="row" spacing={1} mt={0.75} flexWrap="wrap" useFlexGap>
                      <Chip
                        size="small"
                        color={subscription.as === 'block' ? 'warning' : 'default'}
                        label={USE_LABELS[subscription.as]}
                      />
                      <Chip
                        size="small"
                        variant="outlined"
                        label={subscription.protocol === 'atproto-list' ? 'Bluesky list' : 'ActivityPub list'}
                      />
                      {subscription.enforcement === 'settings-only' && (
                        <Chip size="small" variant="outlined" label="Added by an app (not published)" />
                      )}
                      {subscription.enforcement === 'private' && (
                        <Chip size="small" variant="outlined" label="Private (not published)" />
                      )}
                    </Stack>
                  }
                />
                <ListItemSecondaryAction>
                  <IconButton
                    edge="end"
                    size="small"
                    disabled={saving}
                    aria-label="leave list"
                    onClick={() =>
                      void run(
                        () =>
                          dashboardApi.unsubscribeModerationList({
                            resourceUri: subscription.resourceUri,
                            as: subscription.as
                          }),
                        'Subscription removed.'
                      )
                    }
                  >
                    <DeleteIcon fontSize="small" />
                  </IconButton>
                </ListItemSecondaryAction>
              </ListItem>
            ))}
          </List>
        )}
      </Paper>

      <Dialog open={dialog !== null} onClose={() => setDialog(null)} maxWidth="sm" fullWidth>
        <DialogTitle>{dialog?.mode === 'edit' ? 'Edit moderation list' : 'New moderation list'}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2}>
            <TextField
              label="Name"
              value={dialogName}
              onChange={event => setDialogName(event.target.value)}
              inputProps={{ maxLength: 64 }}
              required
              autoFocus
            />
            <TextField
              label="Description"
              value={dialogDescription}
              onChange={event => setDialogDescription(event.target.value)}
              inputProps={{ maxLength: 300 }}
              multiline
              minRows={2}
            />
            <Alert severity="info">Moderation lists are public on ActivityPub and Bluesky.</Alert>
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDialog(null)}>Cancel</Button>
          <Button variant="contained" disabled={saving || !dialogName.trim()} onClick={() => void saveDialog()}>
            {dialog?.mode === 'edit' ? 'Save' : 'Create'}
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={pendingDelete !== null} onClose={() => setPendingDelete(null)} maxWidth="xs" fullWidth>
        <DialogTitle>Delete this list?</DialogTitle>
        <DialogContent dividers>
          <Typography variant="body2" color="text.secondary">
            “{pendingDelete?.name}” is deleted on ActivityPub and Bluesky, for everyone who uses it.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setPendingDelete(null)}>Cancel</Button>
          <Button
            color="error"
            variant="contained"
            disabled={saving}
            onClick={async () => {
              const list = pendingDelete;
              if (!list) return;
              // Your own mute or block of it goes with it (on the server).
              const ok = await run(() => dashboardApi.removeModerationList(list.id), 'Moderation list deleted.');
              if (ok) setPendingDelete(null);
            }}
          >
            Delete
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
};

export default NamedModerationListsPanel;

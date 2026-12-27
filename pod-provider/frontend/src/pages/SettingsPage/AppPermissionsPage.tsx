import DeleteIcon from '@mui/icons-material/Delete';
import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Divider,
  FormControlLabel,
  FormGroup,
  IconButton,
  List,
  ListItem,
  ListItemSecondaryAction,
  ListItemText,
  Stack,
  TextField,
  Tooltip,
  Typography
} from '@mui/material';
import { useTranslate } from 'react-admin';
import { dashboardApi } from './dashboardApi';

type LdpResource = { '@id': string };

type ConsentScope =
  | 'read:moderation'
  | 'write:moderation'
  | 'app:overrides'
  | 'read:trust'
  | 'write:blocks'
  | 'write:mutes'
  | 'read:feeds'
  | 'write:feeds'
  | 'read:chat'
  | 'write:chat'
  | string;

type AppConsent = LdpResource & {
  clientId: string;
  permissions: ConsentScope[];
  createdAt?: string;
  updatedAt?: string;
};

type ScopeColor = 'default' | 'primary' | 'warning';

// label and description are message keys. Blocks and mutes share the wording of the authorisation screen.
const SCOPE_META: Record<string, { label: string; description: string; color: ScopeColor }> = {
  'read:moderation': {
    label: 'app.app_permission.read_moderation',
    description: 'app.app_permission.read_moderation_help',
    color: 'default'
  },
  'write:moderation': {
    label: 'app.app_permission.write_moderation',
    description: 'app.app_permission.write_moderation_help',
    color: 'warning'
  },
  'write:blocks': {
    label: 'app.authorization.write_blocks',
    description: 'app.authorization.write_blocks_help',
    color: 'warning'
  },
  'write:mutes': {
    label: 'app.authorization.write_mutes',
    description: 'app.authorization.write_mutes_help',
    color: 'warning'
  },
  'app:overrides': {
    label: 'app.app_permission.app_overrides',
    description: 'app.app_permission.app_overrides_help',
    color: 'primary'
  },
  'read:trust': {
    label: 'app.app_permission.read_trust',
    description: 'app.app_permission.read_trust_help',
    color: 'default'
  },
  'read:feeds': {
    label: 'app.app_permission.read_feeds',
    description: 'app.app_permission.read_feeds_help',
    color: 'default'
  },
  'write:feeds': {
    label: 'app.app_permission.write_feeds',
    description: 'app.app_permission.write_feeds_help',
    color: 'primary'
  },
  'read:chat': {
    label: 'app.app_permission.read_chat',
    description: 'app.app_permission.read_chat_help',
    color: 'default'
  },
  'write:chat': {
    label: 'app.app_permission.write_chat',
    description: 'app.app_permission.write_chat_help',
    color: 'warning'
  }
};

// A write permission is granted with the read permission it needs (the server refuses it alone).
const READ_FOR_WRITE: Record<string, ConsentScope> = {
  'write:moderation': 'read:moderation',
  'write:trust': 'read:trust',
  'write:feeds': 'read:feeds',
  'write:chat': 'read:chat'
};

const KNOWN_SCOPES: ConsentScope[] = [
  'read:moderation',
  'write:moderation',
  'write:blocks',
  'write:mutes',
  'app:overrides',
  'read:trust',
  'read:feeds',
  'write:feeds',
  'read:chat',
  'write:chat'
];

function normalizePermissions(p: string | string[] | undefined): ConsentScope[] {
  if (!p) return [];
  if (Array.isArray(p)) return p;
  return p
    .split(/[,\s]+/)
    .map(s => s.trim())
    .filter(s => s.length > 0);
}

const AppPermissionsPage = () => {
  const translate = useTranslate();
  const scopeText = (scope: ConsentScope, field: 'label' | 'description') => {
    const meta = SCOPE_META[scope];
    if (!meta) return scope;
    return translate(meta[field]);
  };
  const [consents, setConsents] = useState<AppConsent[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [clientId, setClientId] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<Set<ConsentScope>>(new Set());

  const loadConsents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await dashboardApi.listAppConsents();
      setConsents(res.data || []);
    } catch (e: any) {
      setError(e.message || translate('app.app_permission.load_failed'));
    } finally {
      setLoading(false);
    }
  }, [translate]);

  useEffect(() => {
    loadConsents();
  }, [loadConsents]);

  const toggleScope = (scope: ConsentScope) => {
    setSelectedScopes(prev => {
      const next = new Set(prev);
      if (next.has(scope)) {
        next.delete(scope);
        // Taking away a read permission takes away the write permission that needs it.
        for (const [write, read] of Object.entries(READ_FOR_WRITE)) {
          if (read === scope) next.delete(write);
        }
      } else {
        next.add(scope);
        const read = READ_FOR_WRITE[scope];
        if (read) next.add(read);
      }
      return next;
    });
  };

  const handleGrant = async () => {
    if (clientId.trim().length === 0 || selectedScopes.size === 0) return;
    setSaving(true);
    try {
      await dashboardApi.createAppConsent({
        clientId: clientId.trim(),
        permissions: Array.from(selectedScopes)
      });
      setClientId('');
      setSelectedScopes(new Set());
      await loadConsents();
    } catch (e: any) {
      setError(e.message || translate('app.app_permission.grant_failed'));
    } finally {
      setSaving(false);
    }
  };

  const handleRevoke = async (uri: string) => {
    try {
      await dashboardApi.remove(uri);
      await loadConsents();
    } catch (e: any) {
      setError(e.message || translate('app.app_permission.revoke_failed'));
    }
  };

  return (
    <Box p={3}>
      <Typography variant="h5" gutterBottom>
        {translate('app.app_permission.title')}
      </Typography>
      <Typography variant="body2" color="text.secondary" mb={2}>
        {translate('app.app_permission.description')}
      </Typography>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}

      {loading && <CircularProgress size={20} />}

      {loading === false && consents.length === 0 && (
        <Typography variant="body2" color="text.secondary" mb={2}>
          {translate('app.app_permission.none')}
        </Typography>
      )}

      <List disablePadding>
        {consents.map(consent => {
          const uri = consent['@id'];
          const scopes = normalizePermissions(consent.permissions);
          return (
            <ListItem key={uri} divider alignItems="flex-start" sx={{ py: 1.5 }}>
              <ListItemText
                primary={
                  <Typography variant="body1" fontWeight={500}>
                    {consent.clientId}
                  </Typography>
                }
                secondary={
                  <Stack direction="row" flexWrap="wrap" gap={0.5} mt={0.5}>
                    {scopes.length > 0 ? (
                      scopes.map(scope => {
                        const meta = SCOPE_META[scope];
                        return meta ? (
                          <Tooltip key={scope} title={scopeText(scope, 'description')} arrow>
                            <Chip
                              label={scopeText(scope, 'label')}
                              color={meta.color as ScopeColor}
                              variant="outlined"
                              size="small"
                            />
                          </Tooltip>
                        ) : (
                          <Chip key={scope} label={scope} variant="outlined" size="small" />
                        );
                      })
                    ) : (
                      <Typography variant="caption" color="text.secondary">
                        {translate('app.app_permission.no_scopes')}
                      </Typography>
                    )}
                  </Stack>
                }
              />
              <ListItemSecondaryAction>
                <Tooltip title={translate('app.app_permission.revoke')}>
                  <IconButton
                    edge="end"
                    size="small"
                    sx={{ color: 'error.main' }}
                    onClick={() => handleRevoke(uri)}
                    aria-label={translate('app.app_permission.revoke')}
                  >
                    <DeleteIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              </ListItemSecondaryAction>
            </ListItem>
          );
        })}
      </List>

      <Divider sx={{ my: 3 }} />

      <Box>
        <Typography variant="subtitle1" fontWeight={500} gutterBottom>
          {translate('app.app_permission.grant_title')}
        </Typography>
        <Stack spacing={2}>
          <TextField
            size="small"
            label={translate('app.app_permission.client_id')}
            value={clientId}
            onChange={e => setClientId(e.target.value)}
            fullWidth
          />
          <Box>
            <Typography variant="body2" color="text.secondary" mb={1}>
              {translate('app.app_permission.scopes')}
            </Typography>
            <FormGroup>
              {KNOWN_SCOPES.map(scope => {
                return (
                  <FormControlLabel
                    key={scope}
                    control={
                      <Checkbox size="small" checked={selectedScopes.has(scope)} onChange={() => toggleScope(scope)} />
                    }
                    label={
                      <Box>
                        <Typography variant="body2">{scopeText(scope, 'label')}</Typography>
                        <Typography variant="caption" color="text.secondary">
                          {scopeText(scope, 'description')}
                        </Typography>
                      </Box>
                    }
                  />
                );
              })}
            </FormGroup>
          </Box>
          <Button
            variant="contained"
            disabled={clientId.trim().length === 0 || selectedScopes.size === 0 || saving}
            onClick={handleGrant}
            sx={{ alignSelf: 'flex-start' }}
          >
            {translate('app.app_permission.grant')}
          </Button>
        </Stack>
      </Box>
    </Box>
  );
};

export default AppPermissionsPage;

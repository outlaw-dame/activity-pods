import AddIcon from '@mui/icons-material/Add';
import DeleteIcon from '@mui/icons-material/Delete';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  FormControl,
  FormControlLabel,
  IconButton,
  MenuItem,
  Select,
  Stack,
  Switch,
  TextField,
  Typography
} from '@mui/material';
import React, { useCallback, useEffect, useState } from 'react';
import { dashboardApi } from './dashboardApi';

// Label preferences, kept as Bluesky keeps them (contentLabelPref / adultContentPref) so Bluesky apps and
// ActivityPods apps follow the same settings: what to do with content a subscribed labeler labels. Adult content is
// off by default and is turned on only here, on the owner's own Settings page.

type Visibility = 'ignore' | 'warn' | 'hide';

type LabelPreference = { labeler: string | null; label: string; visibility: Visibility };

type GlobalLabel = {
  label: string;
  adultOnly: boolean;
  defaultVisibility: Visibility;
  visibility: Visibility | null;
  effective: Visibility;
};

type Labeler = { did: string; name: string | null; enabled: boolean; default: boolean };

type LabelSettings = {
  labelers: Labeler[];
  labels: LabelPreference[];
  globalLabels: GlobalLabel[];
  adultContentEnabled: boolean;
};

const GLOBAL_LABEL_NAMES: Record<string, string> = {
  porn: 'Adult content (porn)',
  sexual: 'Sexually suggestive',
  nudity: 'Non-sexual nudity',
  'graphic-media': 'Graphic media (violence, gore)'
};

// Own keys only, so a label named like an Object member (constructor) shows as itself.
const globalLabelName = (label: string): string =>
  (Object.prototype.hasOwnProperty.call(GLOBAL_LABEL_NAMES, label) && GLOBAL_LABEL_NAMES[label]) || label;

const VISIBILITY_NAMES: Record<Visibility, string> = {
  ignore: 'Off (show normally)',
  warn: 'Warn (show behind a warning)',
  hide: 'Hide (drop from feed)'
};

const LABEL_VALUE_RE = /^[a-z!][a-z0-9-]{0,127}$/;

const VisibilitySelect = ({
  value,
  onChange,
  disabled
}: {
  value: Visibility;
  onChange: (value: Visibility) => void;
  disabled?: boolean;
}) => (
  <FormControl size="small" sx={{ minWidth: 240 }}>
    <Select value={value} onChange={e => onChange(e.target.value as Visibility)} disabled={disabled}>
      {(Object.keys(VISIBILITY_NAMES) as Visibility[]).map(option => (
        <MenuItem key={option} value={option}>
          {VISIBILITY_NAMES[option]}
        </MenuItem>
      ))}
    </Select>
  </FormControl>
);

const LabelPreferencesPanel = ({ refreshKey }: { refreshKey?: unknown }) => {
  const [settings, setSettings] = useState<LabelSettings | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [newLabel, setNewLabel] = useState<Record<string, string>>({});
  const [newVisibility, setNewVisibility] = useState<Record<string, Visibility>>({});

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await dashboardApi.getLabelPreferences();
      setSettings((result?.data || null) as LabelSettings | null);
    } catch (err: any) {
      setError(err?.message || 'Failed to load label preferences.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const save = async (change: Parameters<typeof dashboardApi.updateLabelPreferences>[0]) => {
    setSaving(true);
    setError(null);
    try {
      const result = await dashboardApi.updateLabelPreferences(change);
      setSettings((result?.data || null) as LabelSettings | null);
      return true;
    } catch (err: any) {
      setError(err?.message || 'Failed to save label preferences.');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const adultContentEnabled = settings?.adultContentEnabled === true;
  const labelers = (settings?.labelers || []).filter(item => item.enabled);

  const addLabel = (labeler: string) => {
    const label = (newLabel[labeler] || '').trim();
    if (!LABEL_VALUE_RE.test(label)) {
      setError(
        'A label value starts with a lower-case letter (or ! for a system label), then lower-case letters, digits and hyphens (for example "spam" or "rude").'
      );
      return;
    }
    save({ labels: [{ labeler, label, visibility: newVisibility[labeler] || 'warn' }] }).then(saved => {
      if (saved) setNewLabel(current => ({ ...current, [labeler]: '' }));
    });
  };

  return (
    <Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">
        Choose what happens to posts and accounts your labelers label. Bluesky apps and the apps you approved follow
        these same settings.
      </Typography>

      {loading && !settings && <CircularProgress size={20} />}
      {error && <Alert severity="error">{error}</Alert>}

      {settings && (
        <>
          <Box sx={{ p: 1.5, border: '1px solid', borderColor: 'divider', borderRadius: 1.5 }}>
            <FormControlLabel
              control={
                <Switch
                  checked={adultContentEnabled}
                  onChange={e => save({ adultContentEnabled: e.target.checked })}
                  disabled={saving}
                />
              }
              label="Show adult content"
            />
            <Typography variant="body2" color="text.secondary">
              Off by default. While it is off, adult content, sexually suggestive content and graphic media are always
              hidden. Only you can turn this on, here on your Pod's Settings page: apps and Bluesky clients can't.
            </Typography>
          </Box>

          <Box sx={{ p: 1.5, border: '1px solid', borderColor: 'divider', borderRadius: 1.5 }}>
            <Typography variant="subtitle2" gutterBottom>
              Content filters (all labelers)
            </Typography>
            <Stack spacing={1.25}>
              {settings.globalLabels.map(item => {
                const locked = item.adultOnly && !adultContentEnabled;
                return (
                  <Stack
                    key={item.label}
                    direction={{ xs: 'column', md: 'row' }}
                    spacing={1.5}
                    justifyContent="space-between"
                    alignItems={{ xs: 'stretch', md: 'center' }}
                  >
                    <Box>
                      <Typography variant="body2">{globalLabelName(item.label)}</Typography>
                      <Typography variant="caption" color="text.secondary">
                        {locked
                          ? 'Hidden while adult content is off'
                          : `Default: ${VISIBILITY_NAMES[item.defaultVisibility]}`}
                      </Typography>
                    </Box>
                    <VisibilitySelect
                      value={locked ? 'hide' : item.visibility || item.defaultVisibility}
                      onChange={visibility => save({ labels: [{ labeler: null, label: item.label, visibility }] })}
                      disabled={saving || locked}
                    />
                  </Stack>
                );
              })}
            </Stack>
          </Box>

          <Box sx={{ p: 1.5, border: '1px solid', borderColor: 'divider', borderRadius: 1.5 }}>
            <Typography variant="subtitle2" gutterBottom>
              Labels from each labeler
            </Typography>
            <Typography variant="body2" color="text.secondary" mb={1}>
              A labeler's own labels follow what the labeler suggests until you choose here. Add one by its label value,
              as the labeler's Bluesky profile lists it.
            </Typography>

            {labelers.length === 0 ? (
              <Typography variant="body2" color="text.secondary">
                No labelers enabled. Add one under ATProto Labelers.
              </Typography>
            ) : (
              <Stack spacing={1}>
                {labelers.map(labeler => {
                  const own = settings.labels.filter(pref => pref.labeler === labeler.did);
                  return (
                    <Box
                      key={labeler.did}
                      sx={{ p: 1.25, border: '1px solid', borderColor: 'divider', borderRadius: 1.25 }}
                    >
                      <Typography variant="subtitle2">{labeler.name || labeler.did}</Typography>
                      <Typography variant="body2" color="text.secondary" mb={1}>
                        {labeler.did}
                      </Typography>
                      <Stack spacing={1}>
                        {own.map(pref => (
                          <Stack key={pref.label} direction="row" spacing={1} alignItems="center">
                            <Typography variant="body2" sx={{ minWidth: 160 }}>
                              {pref.label}
                            </Typography>
                            <VisibilitySelect
                              value={pref.visibility}
                              onChange={visibility =>
                                save({ labels: [{ labeler: labeler.did, label: pref.label, visibility }] })
                              }
                              disabled={saving}
                            />
                            <IconButton
                              size="small"
                              aria-label="use the labeler's default"
                              onClick={() =>
                                save({ labels: [{ labeler: labeler.did, label: pref.label, visibility: null }] })
                              }
                              disabled={saving}
                            >
                              <DeleteIcon fontSize="small" />
                            </IconButton>
                          </Stack>
                        ))}
                        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
                          <TextField
                            size="small"
                            label="Label value"
                            placeholder="spam"
                            value={newLabel[labeler.did] || ''}
                            onChange={e => setNewLabel(current => ({ ...current, [labeler.did]: e.target.value }))}
                          />
                          <VisibilitySelect
                            value={newVisibility[labeler.did] || 'warn'}
                            onChange={visibility =>
                              setNewVisibility(current => ({ ...current, [labeler.did]: visibility }))
                            }
                            disabled={saving}
                          />
                          <Button
                            size="small"
                            variant="outlined"
                            startIcon={<AddIcon />}
                            onClick={() => addLabel(labeler.did)}
                            disabled={saving || !(newLabel[labeler.did] || '').trim()}
                          >
                            Add label
                          </Button>
                        </Stack>
                      </Stack>
                    </Box>
                  );
                })}
              </Stack>
            )}
          </Box>
        </>
      )}
    </Stack>
  );
};

export default LabelPreferencesPanel;

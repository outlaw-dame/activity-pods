import { Box, Button, FormControlLabel, Stack, Switch, TextField, Typography } from '@mui/material';
import React, { useState } from 'react';

// "Show adult content" and the birth date it rests on. The Pod decides (lib/birth-date.mts): adult content needs a date
// that makes the owner 18 or over, and a date can't be changed again for 48 hours. Apps are told only whether the owner
// is 18 or over, never the date.

export type AdultContentState = {
  adultContentEnabled: boolean;
  adultAge: 'over' | 'under' | 'unknown';
  birthDate: string | null;
  birthDateChangeableAt: string | null;
};

const longDate = (date: Date, options: Intl.DateTimeFormatOptions = {}) =>
  date.toLocaleDateString(undefined, { dateStyle: 'long', ...options });

const AdultContentSetting = ({
  settings,
  saving,
  onSave
}: {
  settings: AdultContentState;
  saving: boolean;
  /** Resolves to whether the Pod took the change. */
  onSave: (change: { adultContentEnabled?: boolean; birthDate?: string }) => Promise<boolean>;
}) => {
  const { adultAge, birthDate, birthDateChangeableAt } = settings;
  const [changing, setChanging] = useState(false);
  const [draft, setDraft] = useState('');
  const asking = !birthDate || changing;
  const today = new Date().toISOString().slice(0, 10);

  const saveDate = async () => {
    if (await onSave({ birthDate: draft })) {
      setChanging(false);
      setDraft('');
    }
  };

  return (
    <Box sx={{ p: 1.5, border: '1px solid', borderColor: 'divider', borderRadius: 1.5 }}>
      <FormControlLabel
        control={
          <Switch
            checked={settings.adultContentEnabled}
            onChange={e => onSave({ adultContentEnabled: e.target.checked })}
            disabled={saving || adultAge !== 'over'}
          />
        }
        label="Show adult content"
      />
      <Typography variant="body2" color="text.secondary">
        Off by default. While it is off, adult content, sexually suggestive content and graphic media are always hidden.
        Only you can turn this on, here on your Pod's Settings page: apps and Bluesky clients can't.
      </Typography>

      {adultAge === 'under' && (
        <Typography variant="body2" sx={{ mt: 1 }}>
          The birth date you gave makes you under 18, so adult content stays off.
        </Typography>
      )}

      {asking ? (
        <Stack
          component="form"
          direction={{ xs: 'column', sm: 'row' }}
          spacing={1}
          sx={{ mt: 1.5, alignItems: { sm: 'flex-start' } }}
          onSubmit={(e: React.FormEvent) => {
            e.preventDefault();
            if (draft) saveDate();
          }}
        >
          <TextField
            type="date"
            size="small"
            label="Your birth date"
            value={draft}
            onChange={e => setDraft(e.target.value)}
            disabled={saving}
            InputLabelProps={{ shrink: true }}
            inputProps={{ max: today }}
            helperText="Adult content is for people aged 18 or over. Apps see only whether you are, never the date."
          />
          <Button type="submit" variant="outlined" disabled={saving || !draft} sx={{ flexShrink: 0 }}>
            Save birth date
          </Button>
          {changing && (
            <Button onClick={() => setChanging(false)} disabled={saving}>
              Cancel
            </Button>
          )}
        </Stack>
      ) : (
        <Box sx={{ mt: 1, display: 'flex', columnGap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
          <Typography variant="body2" color="text.secondary">
            Your birth date: {longDate(new Date(`${birthDate}T00:00:00Z`), { timeZone: 'UTC' })}. Apps never see it.
          </Typography>
          {birthDateChangeableAt ? (
            <Typography variant="body2" color="text.secondary">
              You can change it from {new Date(birthDateChangeableAt).toLocaleString()}.
            </Typography>
          ) : (
            <Button size="small" onClick={() => setChanging(true)} disabled={saving}>
              Change
            </Button>
          )}
        </Box>
      )}
    </Box>
  );
};

export default AdultContentSetting;

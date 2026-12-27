import React from 'react';
import { useTranslate } from 'react-admin';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { Card, FormControlLabel, Radio, RadioGroup, Typography } from '@mui/material';
import { setColorChoice, useColorChoice } from '../../config/colorMode';
import type { ColorChoice } from '../../config/colorMode';

const CHOICES: ColorChoice[] = ['auto', 'light', 'dark'];

const SettingsAppearancePage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const choice = useColorChoice();
  return (
    <>
      <Typography variant="h2" component="h1" noWrap sx={{ mt: 2 }}>
        {translate('app.page.settings_appearance')}
      </Typography>
      <Card sx={{ mt: 1, p: 2 }}>
        <RadioGroup
          aria-label={translate('app.page.settings_appearance')}
          value={choice}
          onChange={(_event, value) => setColorChoice(value as ColorChoice)}
        >
          {CHOICES.map(value => (
            <FormControlLabel
              key={value}
              value={value}
              control={<Radio />}
              label={translate(`app.setting.appearance_${value}`)}
            />
          ))}
        </RadioGroup>
        <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
          {translate('app.helper.appearance')}
        </Typography>
      </Card>
    </>
  );
};

export default SettingsAppearancePage;

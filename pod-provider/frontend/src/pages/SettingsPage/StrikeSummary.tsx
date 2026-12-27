import React from 'react';
import { useLocaleState, useTranslate } from 'react-admin';
import { Box, Chip, Typography } from '@mui/material';
import { colors } from '../../config/tokens';
import { strikeAddress, strikeState } from '../../utils/moderationStrikes';
import type { ReactNode } from 'react';
import type { ModerationStrike } from '../../utils/moderationStrikes';

const STATE_COLORS = { active: 'error', appealed: 'warning', kept: 'error', lifted: 'success' } as const;

interface DetailProps {
  label: string;
  children: ReactNode;
}

export const Detail = ({ label, children }: DetailProps) => (
  <Box>
    <Typography sx={{ fontSize: 13, color: colors.muted }}>{label}</Typography>
    <Typography component="div" sx={{ fontSize: 14, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
      {children}
    </Typography>
  </Box>
);

/** What was taken down, when and why, and how its appeal went: the same for the moderator and the author. */
const StrikeSummary = ({ strike, author }: { strike: ModerationStrike; author?: string }) => {
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const date = (value: string) => new Date(value).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' });
  const state = strikeState(strike);
  const { snapshot, appeal } = strike;

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
        <Typography component="h2" sx={{ fontSize: 16, fontWeight: 500, color: colors.dark }}>
          {translate(`app.strike.kind.${strike.kind}`)}
        </Typography>
        <Chip
          size="small"
          variant="outlined"
          color={STATE_COLORS[state]}
          label={translate(`app.strike.state.${state}`)}
        />
        <Typography sx={{ fontSize: 13, color: colors.muted }}>{date(strike.createdAt)}</Typography>
      </Box>
      {author && <Detail label={translate(`app.strike.author.${strike.kind}`)}>{author}</Detail>}
      {snapshot?.text && <Detail label={translate('app.strike.said')}>{snapshot.text}</Detail>}
      <Detail label={translate('app.strike.address')}>{strikeAddress(strike)}</Detail>
      <Detail label={translate('app.strike.why')}>
        {translate(`app.strike.reason.${strike.reasonType}`, { _: strike.reasonType })}
        {strike.reason ? `: ${strike.reason}` : ''}
      </Detail>
      {appeal && (
        <Detail label={`${translate('app.strike.appeal')} · ${date(appeal.at)}`}>
          {appeal.text ?? translate('app.strike.appeal_sent')}
        </Detail>
      )}
      {appeal?.decision && (
        <Detail label={`${translate('app.strike.decision')}${appeal.decidedAt ? ` · ${date(appeal.decidedAt)}` : ''}`}>
          {translate(`app.strike.decided.${appeal.decision}`)}
          {appeal.note ? `: ${appeal.note}` : ''}
        </Detail>
      )}
    </Box>
  );
};

export default StrikeSummary;

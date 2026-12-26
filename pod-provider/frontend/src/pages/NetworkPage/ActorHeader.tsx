import React from 'react';
import { useLocaleState, useNotify, useTranslate } from 'react-admin';
import { Avatar, Box, IconButton, Typography } from '@mui/material';
import { CopyToClipboard } from 'react-copy-to-clipboard';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import ContactActions from '../../common/ContactActions';
import SurfaceCard from '../../layout/SurfaceCard';
import { colors } from '../../config/tokens';
import type useActor from '../../hooks/useActor';

interface ActorHeaderProps {
  /** The actor, as useActor returns it. */
  actor: ReturnType<typeof useActor>;
  publicProfileOnly?: boolean;
}

const ActorHeader = ({ actor, publicProfileOnly }: ActorHeaderProps) => {
  const translate = useTranslate();
  const notify = useNotify();
  const [locale] = useLocaleState();
  const created = new Date(actor['dc:created'] ?? NaN);

  return (
    <SurfaceCard sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 2 }}>
      <Avatar
        src={actor.image}
        alt={translate('app.accessibility.profile_picture_of', { name: actor.name })}
        sx={{ width: 72, height: 72, fontSize: 28 }}
      >
        {actor.name?.toUpperCase()[0]}
      </Avatar>
      <Box sx={{ flex: '1 1 240px', minWidth: 0 }}>
        <Typography noWrap sx={{ fontSize: { xs: 24, sm: 32 }, fontWeight: 500, lineHeight: 1.2 }}>
          {actor.name}
        </Typography>
        {actor.webfinger && (
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, color: colors.text }}>
            <Typography noWrap sx={{ fontSize: 13, lineHeight: 1.3 }}>
              {actor.webfinger}
            </Typography>
            <CopyToClipboard
              text={actor.webfinger}
              onCopy={() => notify('app.message.copied_to_clipboard', { type: 'success' })}
            >
              <IconButton aria-label={translate('app.action.copy')} sx={{ p: 0.25, color: 'inherit' }}>
                <ContentCopyIcon sx={{ fontSize: 14 }} />
              </IconButton>
            </CopyToClipboard>
          </Box>
        )}
        {!Number.isNaN(created.getTime()) && (
          <Typography sx={{ fontSize: 13, lineHeight: 1.3, color: colors.muted }}>
            {translate('app.dashboard.account_created')}{' '}
            <Box component="span" sx={{ color: colors.text }}>
              {created.toLocaleDateString(locale, { year: 'numeric', month: 'long', day: 'numeric' })}
            </Box>
          </Typography>
        )}
      </Box>
      <ContactActions actor={actor} publicProfileOnly={publicProfileOnly} />
    </SurfaceCard>
  );
};

export default ActorHeader;

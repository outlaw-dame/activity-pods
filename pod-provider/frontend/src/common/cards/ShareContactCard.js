import React, { useEffect, useState } from 'react';
import { Box, Button, Typography } from '@mui/material';
import { useTranslate } from 'react-admin';
import { CopyToClipboard } from 'react-copy-to-clipboard';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import CheckIcon from '@mui/icons-material/Check';
import useContactLink from '../../hooks/useContactLink';
import SurfaceCard from '../../layout/SurfaceCard';
import { colors } from '../../config/tokens';

const ShareContactCard = () => {
  const translate = useTranslate();
  const { contactLink, status } = useContactLink();
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return undefined;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);

  return (
    <SurfaceCard sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Typography noWrap sx={{ fontSize: 15, fontWeight: 500, lineHeight: 1.2, color: colors.dark }}>
          {translate('app.dashboard.contact_link')}
        </Typography>
        <Typography noWrap title={contactLink} sx={{ fontSize: 13, lineHeight: 1.2, color: colors.dark50 }}>
          {translate(status === 'error' ? 'app.message.loading_invite_link_failed' : 'app.dashboard.contact_link_help')}
        </Typography>
      </Box>
      <CopyToClipboard text={contactLink || ''} onCopy={() => setCopied(true)}>
        <Button
          variant="outlined"
          disabled={status !== 'loaded'}
          aria-label={translate('app.accessibility.copy_invitation_link_button')}
          endIcon={copied ? <CheckIcon /> : <ContentCopyIcon />}
          sx={{ flexShrink: 0, px: 1.5, '& .MuiButton-endIcon': { ml: 0.5 } }}
        >
          {translate(copied ? 'app.dashboard.copied' : 'app.dashboard.copy')}
        </Button>
      </CopyToClipboard>
    </SurfaceCard>
  );
};

export default ShareContactCard;

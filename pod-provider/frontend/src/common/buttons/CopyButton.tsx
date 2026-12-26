import React, { useState } from 'react';
import { CopyToClipboard } from 'react-copy-to-clipboard';
import { IconButton, Tooltip } from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import FileCopyOutlinedIcon from '@mui/icons-material/FileCopyOutlined';
import { useTranslate } from 'react-admin';

const useStyles = makeStyles(() => ({
  icon: {
    position: 'absolute',
    top: -2,
    left: 5
  }
}));

const CopyButton = ({ text, className }: { text: string; className?: string }) => {
  const [copied, setCopied] = useState(false);
  const classes = useStyles();
  const translate = useTranslate();
  // useStyles defines no wrapper class, so the span's className is undefined.
  return (
    <span className={(classes as Record<string, string | undefined>).wrapper}>
      <CopyToClipboard text={text} onCopy={() => setCopied(true)}>
        <Tooltip title={translate(copied ? 'app.message.copied_to_clipboard' : 'app.action.copy')} placement="top">
          <IconButton size="small" className={className}>
            <FileCopyOutlinedIcon fontSize="inherit" />
          </IconButton>
        </Tooltip>
      </CopyToClipboard>
    </span>
  );
};

export default CopyButton;

import React, { useCallback, useState, useEffect } from 'react';
import { useTranslate, useLocaleState } from 'react-admin';
import { List, ListItem, ListItemIcon, ListItemText, ListSubheader, Switch } from '@mui/material';
import FolderIcon from '@mui/icons-material/Folder';
import CreateNewFolderIcon from '@mui/icons-material/CreateNewFolder';
import OutboxIcon from '@mui/icons-material/Outbox';
import MoveToInboxIcon from '@mui/icons-material/MoveToInbox';
import SearchIcon from '@mui/icons-material/Search';
import GroupAddIcon from '@mui/icons-material/GroupAdd';
import PlaylistAddIcon from '@mui/icons-material/PlaylistAdd';
import ManageAccountsIcon from '@mui/icons-material/ManageAccounts';
import HelpOutlineIcon from '@mui/icons-material/HelpOutline';
import BlockIcon from '@mui/icons-material/Block';
import VolumeOffIcon from '@mui/icons-material/VolumeOff';
import ShieldIcon from '@mui/icons-material/Shield';
import PersonAddIcon from '@mui/icons-material/PersonAdd';
import FavoriteIcon from '@mui/icons-material/Favorite';
import ShareIcon from '@mui/icons-material/Share';
import { arrayOf } from '../../utils';
import { accessNeedName } from '../../utils/accessNeedName';
import useFetchShapeTree from '../../hooks/useFetchShapeTree';
import type { Dispatch, ElementType, ReactNode, SetStateAction } from 'react';
import type { AccessNeed, JsonLdDocument } from '../../hooks/useAccessNeeds';

interface SpecialRight {
  label: string;
  help?: string;
  icon: ElementType;
}

interface ParsedAccessNeed {
  label: ReactNode;
  /** The label as plain text, which names the switch for screen readers. */
  name: string;
  help?: string;
  icon: ElementType;
  accessNeed: AccessNeed;
}

interface AccessNeedsListProps {
  accessNeeds: AccessNeed[];
  required?: boolean;
  /** The URIs of the allowed access needs, and the allowed special rights. */
  allowedAccessNeeds: string[];
  setAllowedAccessNeeds: Dispatch<SetStateAction<string[]>>;
}

const specialRights: Record<string, SpecialRight> = {
  'apods:ReadInbox': {
    label: 'app.authorization.read_inbox',
    icon: MoveToInboxIcon
  },
  'apods:ReadOutbox': {
    label: 'app.authorization.read_outbox',
    icon: OutboxIcon
  },
  'apods:PostOutbox': {
    label: 'app.authorization.post_outbox',
    help: 'app.authorization.post_outbox_help',
    icon: OutboxIcon
  },
  // Follows and follow requests, and likes, boosts and reactions, sent through the outbox (lib/app-outbox-rights.mts).
  'apods:Follow': {
    label: 'app.authorization.follow',
    help: 'app.authorization.follow_help',
    icon: PersonAddIcon
  },
  'apods:Interact': {
    label: 'app.authorization.interact',
    icon: FavoriteIcon
  },
  'apods:QuerySparqlEndpoint': {
    label: 'app.authorization.query_sparql_endpoint',
    icon: SearchIcon
  },
  'apods:CreateGroup': {
    label: 'app.authorization.create_social_group',
    icon: GroupAddIcon
  },
  'apods:ReadGroups': {
    label: 'app.authorization.read_social_groups',
    icon: FolderIcon
  },
  'apods:CreateWacGroup': {
    label: 'app.authorization.create_wac_group',
    icon: GroupAddIcon
  },
  'apods:CreateCollection': {
    label: 'app.authorization.create_collection',
    help: 'app.authorization.create_collection_help',
    icon: PlaylistAddIcon
  },
  'apods:UpdateWebId': {
    label: 'app.authorization.update_webid',
    icon: ManageAccountsIcon
  },
  // The block and mute permissions (write:blocks, write:mutes on the Pod's app endpoints). Shown only when the app
  // asks for them; granted only when the owner switches them on.
  'apods:WriteBlocks': {
    label: 'app.authorization.write_blocks',
    help: 'app.authorization.write_blocks_help',
    icon: BlockIcon
  },
  'apods:WriteMutes': {
    label: 'app.authorization.write_mutes',
    help: 'app.authorization.write_mutes_help',
    icon: VolumeOffIcon
  },
  // read:moderation and write:moderation on the Pod's app endpoints: the owner's filters, mutes, blocks, preferences
  // and trusted moderation sources.
  'apods:ReadModeration': {
    label: 'app.authorization.read_moderation',
    help: 'app.authorization.read_moderation_help',
    icon: ShieldIcon
  },
  'apods:WriteModeration': {
    label: 'app.authorization.write_moderation',
    help: 'app.authorization.write_moderation_help',
    icon: ShieldIcon
  }
};

const AccessNeedsList = ({
  accessNeeds,
  required,
  allowedAccessNeeds,
  setAllowedAccessNeeds
}: AccessNeedsListProps) => {
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const fetchShapeTree = useFetchShapeTree();
  const [parsedAccessNeeds, setParsedAccessNeeds] = useState<ParsedAccessNeed[]>([]);

  const parseAccessNeed = useCallback(
    async (accessNeed: AccessNeed): Promise<ParsedAccessNeed> => {
      if (typeof accessNeed === 'string') {
        const specialRight: SpecialRight | undefined = specialRights[accessNeed];
        if (specialRight) {
          const label = translate(specialRight.label);
          return {
            label,
            name: label,
            help: specialRight.help ? translate(specialRight.help) : undefined,
            icon: specialRight.icon,
            accessNeed
          };
        } else {
          const label = translate('app.authorization.unknown', { key: accessNeed });
          return {
            label,
            name: label,
            icon: HelpOutlineIcon,
            accessNeed
          };
        }
      } else {
        const accessRights: string[] = [];

        const shapeTree = await fetchShapeTree(accessNeed['interop:registeredShapeTree']);

        const hasRead = arrayOf(accessNeed['interop:accessMode']).includes('acl:Read');
        const hasAppend = arrayOf(accessNeed['interop:accessMode']).includes('acl:Append');
        const hasWrite = arrayOf(accessNeed['interop:accessMode']).includes('acl:Write');
        const hasControl = arrayOf(accessNeed['interop:accessMode']).includes('acl:Control');

        if (hasRead) accessRights.push(translate('app.authorization.read'));
        if (hasAppend) accessRights.push(translate('app.authorization.append'));
        if (hasWrite) accessRights.push(translate('app.authorization.write'));
        if (hasControl) accessRights.push(translate('app.authorization.control'));

        return {
          label: (
            <span>
              {accessRights.join('/')}{' '}
              {shapeTree.label ? (
                <span title={shapeTree.types?.join(', ')} style={{ textDecoration: 'underline dotted grey' }}>
                  {shapeTree.label[locale]}
                </span>
              ) : (
                shapeTree.types?.join(', ')
              )}
            </span>
          ),
          name: accessNeedName(accessRights, shapeTree, locale),
          // Control lets the app change who can see this data, other apps' items included: said in plain words, as
          // Bluesky keeps changing a space's members apart from writing in it.
          help: hasControl ? translate('app.authorization.control_help') : undefined,
          icon: hasControl ? ShareIcon : hasAppend || hasWrite ? CreateNewFolderIcon : FolderIcon,
          accessNeed
        };
      }
    },
    [translate, locale]
  );

  const toggle = useCallback(
    (accessNeed: AccessNeed, checked: boolean) => {
      // A special right is a string, which has no id: it is compared and stored as is.
      const accessNeedId: string | undefined = (accessNeed as JsonLdDocument)?.id;
      if (checked) {
        setAllowedAccessNeeds(a => a.filter(a => a !== accessNeed && a !== accessNeedId));
      } else {
        setAllowedAccessNeeds(a => [...a, accessNeedId || (accessNeed as string)]);
      }
    },
    [setAllowedAccessNeeds]
  );

  useEffect(() => {
    Promise.all(accessNeeds.map(accessNeed => parseAccessNeed(accessNeed))).then(results =>
      setParsedAccessNeeds(results)
    );
  }, [accessNeeds, setParsedAccessNeeds]);

  if (accessNeeds.length === 0) return null;

  return (
    <List
      sx={{ width: '100%', bgcolor: 'background.paper' }}
      subheader={
        <ListSubheader sx={{ p: 0, lineHeight: 3 }}>
          {translate(required ? 'app.authorization.required' : 'app.authorization.optional')}
        </ListSubheader>
      }
    >
      {parsedAccessNeeds.map(({ label, name, help, icon, accessNeed }, i) => {
        const checked = arrayOf(allowedAccessNeeds).some(
          (a: string) => a === accessNeed || a === (accessNeed as JsonLdDocument)?.id
        );
        return (
          <ListItem key={i} sx={{ p: 0 }}>
            <ListItemIcon sx={{ minWidth: 36 }}>{React.createElement(icon)}</ListItemIcon>
            <ListItemText primary={label} secondary={help} />
            <Switch
              edge="end"
              onChange={() => toggle(accessNeed, checked)}
              checked={checked}
              disabled={required}
              inputProps={{ 'aria-label': name }}
            />
          </ListItem>
        );
      })}
    </List>
  );
};

export default AccessNeedsList;

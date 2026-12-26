import React, { useState } from 'react';
import { useTranslate, useListContext } from 'react-admin';
import type { RaRecord } from 'react-admin';
import { Link } from 'react-router-dom';
import { Avatar, Box, Button, Typography } from '@mui/material';
import Header from '../../common/Header';
import AddIcon from '@mui/icons-material/Add';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import List from '../../layout/List';
import SearchField from '../../layout/SearchField';
import SurfaceCard from '../../layout/SurfaceCard';
import TagsButton from '../../common/buttons/TagsButton';
import ContactRequestsBlock from '../../common/blocks/ContactRequestsBlock';
import { formatUsername } from '../../utils';
import { colors } from '../../config/tokens';

const ContactCard = ({ record }: { record: RaRecord }) => {
  const translate = useTranslate();
  const name = record['vcard:given-name'] || 'Unknown';
  const initial = name.toUpperCase()[0];
  const webfingerId = formatUsername(record.describes);

  return (
    <SurfaceCard
      component={Link}
      to={`/network/${webfingerId}`}
      sx={{
        display: 'flex',
        alignItems: 'center',
        gap: 1,
        textDecoration: 'none',
        '&:hover': { borderColor: 'primary.main' },
        '&:focus-visible': { outline: '2px solid', outlineColor: 'primary.main' }
      }}
      aria-label={translate('app.action.view_contact_profile', { name })}
    >
      <Avatar
        src={record['vcard:photo']}
        alt={translate('app.accessibility.profile_picture_of', { name })}
        sx={{ width: 32, height: 32, fontSize: 14 }}
      >
        {initial}
      </Avatar>
      <Box sx={{ minWidth: 0 }}>
        <Typography noWrap sx={{ fontSize: 15, fontWeight: 500, lineHeight: 1.2, color: colors.dark }}>
          {name}
        </Typography>
        {webfingerId && (
          <Typography noWrap title={webfingerId} sx={{ fontSize: 13, lineHeight: 1.2, color: colors.muted }}>
            @{webfingerId.replace(/^@/, '').split('@')[0]}
          </Typography>
        )}
      </Box>
    </SurfaceCard>
  );
};

const ContactGrid = ({ search }: { search: string }) => {
  const translate = useTranslate();
  const { data } = useListContext();
  if (!data || data.length === 0) return null;

  const query = search.trim().toLowerCase();
  const contacts = data.filter(
    record =>
      !query ||
      `${record['vcard:given-name'] || ''} ${formatUsername(record.describes) || ''}`.toLowerCase().includes(query)
  );

  if (contacts.length === 0) {
    return <Typography sx={{ py: 4, textAlign: 'center' }}>{translate('app.dashboard.no_results')}</Typography>;
  }

  return (
    <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 1 }}>
      {contacts.map(record => (
        <ContactCard key={record.id} record={record} />
      ))}
    </Box>
  );
};

const NetworkPage = () => {
  const { identity } = useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const [search, setSearch] = useState('');
  if (!identity?.id) return null;
  return (
    <>
      <Header title="app.titles.network" />
      <List
        resource="Profile"
        title={translate('app.dashboard.page_contacts')}
        actions={[
          <TagsButton />,
          <Button to="/network/request" component={Link} variant="contained" endIcon={<AddIcon />}>
            {translate('app.dashboard.new_request')}
          </Button>,
          <SearchField value={search} onChange={setSearch} />
        ]}
        sort={{ field: 'vcard:given-name', order: 'ASC' }}
        perPage={1000}
      >
        <ContactRequestsBlock />
        <ContactGrid search={search} />
      </List>
    </>
  );
};

export default NetworkPage;

import React, { useEffect, useState } from 'react';
import { useGetList, useTranslate } from 'react-admin';
import { Checkbox, ListItemAvatar, Avatar, Typography, TextField, Chip, Autocomplete } from '@mui/material';
import { arrayOf, colorFromString } from '../../utils';
import type { HTMLAttributes, ReactNode, SyntheticEvent } from 'react';
import type { Identifier, RaRecord } from 'react-admin';
import type { AutocompleteChangeDetails, AutocompleteChangeReason, AutocompleteProps } from '@mui/material';

type OptionRenderer = (props: HTMLAttributes<HTMLLIElement>, record: RaRecord, selected: boolean) => ReactNode;

/** See the ResourceSelectWithTagsProps typedef below. Any other prop goes to MUI's Autocomplete. */
export interface ResourceSelectWithTagsProps extends Omit<
  Partial<AutocompleteProps<Identifier, true, false, false>>,
  'onChange' | 'renderOption' | 'value' | 'options'
> {
  relationshipPredicate: string;
  labelTagPredicate: string;
  colorTagPredicate?: string;
  avatarTagPredicate?: string;
  colorResourcePredicate?: string;
  avatarResourcePredicate?: string;
  labelResourcePredicate: string;
  ownerIdResourcePredicate: string;
  showColors: boolean;
  resourceDefaultIcon?: ReactNode;
  tagDefaultIcon?: ReactNode;
  entityResource: string;
  tagResource: string;
  resourceName?: string;
  tagName?: string;
  /** Called with the ids of all selected resources (not tags). */
  onSelectionChange: (selection: { ids: Identifier[] }) => void;
  excludeIds: Identifier[];
  renderTagOption?: OptionRenderer;
  renderResourceOption?: OptionRenderer;
  /** The selected resource ids, when the parent keeps them. */
  value?: Identifier[];
}

/**
 * @typedef {import('react-admin').Record} Record

 * @typedef ResourceSelectWithTagsProps
 * @property {string} relationshipPredicate Tag field name that contains the list of resource ids.
 * @property {string} labelTagPredicate Tag field name that contains the tag label to show.
 * @property {string} [colorTagPredicate] Tag field name that contains the tag color, if present.
 * @property {string} [avatarTagPredicate] Tag field name that contains the tag avatar URI, if present.
 * @property {string} [colorResourcePredicate] Resource field name that contains the resource color, if present.
 * @property {string} [avatarResourcePredicate] Resource field name that contains the resource avatar URI, if present.
 * @property {string} labelResourcePredicate Resource field name that contains the resource label to show.
 * @property {string} [ownerIdResourcePredicate] Resource field name that contains the id as specified in the tag's relationship data.
 * @property {boolean} showColors Whether to color tags (based on the tag name), when the tag doesn't have one.
 * @property {JSX.Element} [resourceDefaultIcon] Icon to show for resources that don't have an avatar.
 * @property {JSX.Element} [tagDefaultIcon] Icon to show for tags that don't have an avatar.
 * @property {string} entityResource The resource name of the entities that can be selected.
 * @property {string} tagResource The resource name of the tags that can be selected.
 * @property {string} resourceName Display name of the resource, used for grouping.
 * @property {string} tagName Display name of the tag, used for grouping.
 * @property {({ ids }: { ids: import('react-admin').Identifier[] }) => void} onSelectionChange
 *   Called, when a new set of resources is selected. Includes the ids of all selected resources (not tags):
 * @property {import('react-admin').Identifier[]} excludeIds Ids of resources and tags that won't not be shown.
 *  This is for example useful, when a tag's owners are to be edited with this component.
 * @property {(tag: Record, selected: boolean) => JSX.Element} renderTagOption
 *  Custom renderer for tag options. Receives the tag record and whether it is selected.
 * @property {(resource: Record, selected: boolean) => JSX.Element} renderResourceOption
 *  Custom renderer for resource options. Receives the resource record and whether it is selected.
 */

/**
 * Autocomplete select that allows to select resources based on
 * their tags besides regular resource selection.
 *
 * The tag resources need to have a relationship field that is a list of resource ids.
 *
 * @param {import('@mui/material').AutocompleteProps & ResourceSelectWithTagsProps} props
 */
const ResourceSelectWithTags = (props: ResourceSelectWithTagsProps) => {
  const {
    relationshipPredicate,
    labelTagPredicate,
    colorTagPredicate,
    colorResourcePredicate,
    avatarTagPredicate,
    avatarResourcePredicate,
    labelResourcePredicate,
    ownerIdResourcePredicate,
    showColors,
    tagResource,
    entityResource,
    resourceDefaultIcon,
    tagDefaultIcon,
    resourceName,
    tagName,
    excludeIds,
    onSelectionChange,
    renderTagOption: renderTagOptionProp,
    renderResourceOption: renderResourceOptionProp,
    ...restProps
  } = props;

  const translate = useTranslate();
  // The selected resource state is maintained by the parent, if props.value is set.
  const [selectedResourceIds, setSelectedResources] = useState<Identifier[]>(props.value || []);
  useEffect(() => {
    setSelectedResources(props.value || []);
  }, [props.value]);

  const { data: tagDataRaw, isLoading: isLoadingTags } = useGetList(tagResource, {
    pagination: { page: 1, perPage: Infinity }
  });
  const { data: resourceDataRaw, isLoading: isLoadingResources } = useGetList(entityResource, {
    pagination: { page: 1, perPage: Infinity }
  });
  const tagData: Record<string, RaRecord> = Object.fromEntries((tagDataRaw || []).map(tag => [tag.id, tag]));
  const resourceData: Record<string, RaRecord> = Object.fromEntries((resourceDataRaw || []).map(r => [r.id, r]));

  // Create a map from the tag's owner id to the resource id. Helpful for mapping the tag's owners to corresponding resources.
  const ownerToResourceIds: Record<string, string> = Object.fromEntries(
    Object.entries(resourceData).map(([id, resource]) => [resource[ownerIdResourcePredicate], id])
  );
  const resourceToOwnerIds: Record<string, Identifier> = Object.fromEntries(
    Object.entries(resourceData).map(([id, resource]) => [id, resource[ownerIdResourcePredicate]])
  );

  // Create list of all resources and tags, sorted by their label as autocomplete select options.
  // First, all tags are shown, then all resources.
  const options = [
    ...Object.values(tagData)
      .sort((tag1, tag2) => (tag1[labelTagPredicate] || '').localeCompare(tag2[labelTagPredicate]))
      .map(tag => tag.id),
    ...Object.values(resourceData)
      .sort((resource1, resource2) =>
        (resource1[labelResourcePredicate] || '').localeCompare(resource2[labelResourcePredicate])
      )
      .map(resource => resource.id)
    // Exclude ids that should not be shown.
  ].filter(id => !excludeIds.includes(id));

  // We use this helper to identify selected tags, since those are not part
  // of the values list (i.e. selectedResourceIds).
  const isTagSelected = (tag: RaRecord) => {
    const tagOwners = arrayOf(tag[relationshipPredicate]);
    if (tagOwners.length === 0) return false;
    const selectedOwnerIds = selectedResourceIds.map(id => resourceToOwnerIds[id]);
    return tagOwners.every(ownerId => selectedOwnerIds.includes(ownerId));
  };

  const handleChange = (
    event: SyntheticEvent,
    values: Identifier[],
    reason: AutocompleteChangeReason,
    details?: AutocompleteChangeDetails<Identifier>
  ) => {
    // A clear (for example with Escape) comes without details: nothing to add or remove then.
    if (!details) return;
    const { option: optionId } = details;
    // Collect what resources to remove / add.
    const newSelectedResourceIds: Identifier[] = [];
    const deselectedResourceIds: Identifier[] = [];

    // If the option is a tag, we need to add / remove all resources that have this tag.
    if (tagData[optionId]) {
      const clickedTag = tagData[optionId];
      const resourceIds = arrayOf(clickedTag[relationshipPredicate]).map(ownersId => ownerToResourceIds[ownersId]);

      // If the tag was selected...
      // (We can't check `reason` here, because the tags are not part of the values list.)
      if (!isTagSelected(clickedTag)) {
        newSelectedResourceIds.push(...resourceIds);
      } else {
        deselectedResourceIds.push(...resourceIds);
      }
      // If the option was a resource...
    } else if (resourceData[optionId]) {
      if (reason === 'selectOption') {
        newSelectedResourceIds.push(optionId);
      } else if (reason === 'removeOption') {
        deselectedResourceIds.push(optionId);
      }
    }

    const allSelectedResourceIds = [
      ...new Set([...selectedResourceIds, ...newSelectedResourceIds].filter(id => !deselectedResourceIds.includes(id)))
    ];

    setSelectedResources(allSelectedResourceIds);
    onSelectionChange({ ids: allSelectedResourceIds });
  };

  const renderTagOption =
    renderTagOptionProp ||
    function (props: HTMLAttributes<HTMLLIElement>, tag: RaRecord, selected: boolean) {
      // An unset predicate reads no field.
      const tagColor =
        (colorTagPredicate ? tag[colorTagPredicate] : undefined) ||
        (showColors && colorFromString(tag[labelTagPredicate]));
      return (
        <li {...props}>
          <Checkbox checked={selected} />
          {((avatarTagPredicate ? tag[avatarTagPredicate] : undefined) || tagDefaultIcon) && (
            <ListItemAvatar
              style={{
                marginLeft: '9px',
                marginRight: '9px',
                minWidth: '40px'
              }}
            >
              <Avatar
                src={avatarTagPredicate ? tag[avatarTagPredicate] : undefined}
                style={{
                  backgroundColor: tagColor,
                  border: '1px solid #bdbdbd'
                }}
              >
                {tagDefaultIcon}
              </Avatar>
            </ListItemAvatar>
          )}
          <Chip
            size="small"
            variant="outlined"
            style={{ backgroundColor: tagColor, ...(tagColor && { color: '#373737' }), marginLeft: '9px' }}
            label={tag[labelTagPredicate]}
          />
        </li>
      );
    };

  const renderResourceOption =
    renderResourceOptionProp ||
    function (props: HTMLAttributes<HTMLLIElement>, option: RaRecord, selected: boolean) {
      return (
        <li {...props}>
          <Checkbox checked={selected} />
          {((avatarResourcePredicate ? option[avatarResourcePredicate] : undefined) || resourceDefaultIcon) && (
            <ListItemAvatar
              style={{
                marginLeft: '9px',
                marginRight: '9px',
                minWidth: '40px'
              }}
            >
              <Avatar
                src={avatarResourcePredicate ? option[avatarResourcePredicate] : undefined}
                style={{
                  backgroundColor: colorResourcePredicate ? option[colorResourcePredicate] : undefined,
                  border: '1px solid #bdbdbd'
                }}
              >
                {resourceDefaultIcon}
              </Avatar>
            </ListItemAvatar>
          )}
          <Typography variant="body2" color="textPrimary" style={{ marginLeft: '9px' }}>
            {option[labelResourcePredicate]}
          </Typography>
        </li>
      );
    };

  return (
    <Autocomplete
      multiple
      options={options}
      value={selectedResourceIds}
      groupBy={option => (tagData[option] ? tagName || tagResource : resourceName || entityResource)}
      getOptionLabel={id => resourceData[id]?.[labelResourcePredicate] || tagData[id]?.[labelTagPredicate] || ''}
      onChange={handleChange}
      renderInput={params => (
        <TextField {...params} variant="outlined" label={translate('auth.input.agent_select')} fullWidth />
      )}
      renderOption={(props, optionId) => {
        // If the option is a tag..
        if (tagData[optionId]) {
          return renderTagOption(props, tagData[optionId], isTagSelected(tagData[optionId]));
        } else if (resourceData[optionId]) {
          return renderResourceOption(props, resourceData[optionId], selectedResourceIds.includes(optionId));
        }
      }}
      loading={isLoadingTags || isLoadingResources}
      fullWidth
      disableCloseOnSelect
      clearIcon={null}
      {...restProps}
    />
  );
};

ResourceSelectWithTags.defaultProps = {
  showColors: true,
  excludeIds: [],
  ownerIdResourcePredicate: 'id'
};

export default ResourceSelectWithTags;

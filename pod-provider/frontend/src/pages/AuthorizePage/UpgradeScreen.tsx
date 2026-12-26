import React, { useEffect, useState, useCallback } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogContentText,
  DialogActions
} from '@mui/material';
import WarningIcon from '@mui/icons-material/Warning';
import SimpleBox from '../../layout/SimpleBox';
import useAccessNeeds from '../../hooks/useAccessNeeds';
import type { AccessNeed, JsonLdDocument } from '../../hooks/useAccessNeeds';
import useGrants from '../../hooks/useGrants';
import type { Grant } from '../../hooks/useGrants';
import AccessNeedsList from '../../common/list/AccessNeedsList';
import ProgressMessage from '../../common/ProgressMessage';
import AppHeader from './AppHeader';
import { arrayOf } from '../../utils';
import useRemoveApp from '../../hooks/useRemoveApp';
import useUpgradeApp from '../../hooks/useUpgradeApp';
import { hasMissingRequirements, initialConsentSelection, persistApprovedUpgrade } from './consentPolicy.mjs';

interface MissingAccessNeeds {
  required: AccessNeed[];
  optional: AccessNeed[];
}

type UpgradeStep = 'preparation' | 'ask' | 'upgrade' | 'upgrading' | 'error';

interface UpgradeScreenProps {
  /** The app's JSON-LD description (interop:Application). */
  application: JsonLdDocument;
  accessApp: () => Promise<void>;
  isTrustedApp: boolean;
}

const UpgradeScreen = ({ application, accessApp, isTrustedApp }: UpgradeScreenProps) => {
  const [step, setStep] = useState<UpgradeStep>();
  const [rejectDialogOpen, setRejectDialogOpen] = React.useState(false);
  const [allowedAccessNeeds, setAllowedAccessNeeds] = useState<string[]>([]);
  const [grantedAccessNeeds, setGrantedAccessNeeds] = useState<string[]>([]);
  const [missingAccessNeeds, setMissingAccessNeeds] = useState<MissingAccessNeeds>({ required: [], optional: [] });
  const translate = useTranslate();
  const notify = useNotify();
  const removeApp = useRemoveApp();
  const upgradeApp = useUpgradeApp();

  const { requiredAccessNeeds, optionalAccessNeeds, loaded: accessNeedsLoaded } = useAccessNeeds(application);

  const { grants, loaded: grantsLoaded, error: grantsError } = useGrants(application.id);

  useEffect(() => {
    (async () => {
      if (step === 'upgrade') {
        try {
          setStep('upgrading');

          // The app may have added optional rights since its last install.
          // Unchecked optional rights are not silently granted on upgrade.
          // Even an explicit refusal of all *new* optional permissions
          // must acknowledge the updated app manifest. Otherwise
          // app-status keeps reporting upgradeNeeded and loops back here.
          // Only already-granted + explicitly checked rights are persisted.
          await persistApprovedUpgrade({
            appUri: application.id,
            existingGrants: grantedAccessNeeds,
            requiredMissing: missingAccessNeeds.required,
            selectedMissing: allowedAccessNeeds,
            optionalMissing: missingAccessNeeds.optional,
            upgradeApp
          });

          await accessApp();
        } catch (e) {
          setStep('error');
          notify(`Error on app upgrade: ${(e as Error).message}`, { type: 'error' });
        }
      }
    })();
  }, [
    application,
    upgradeApp,
    allowedAccessNeeds,
    grantedAccessNeeds,
    missingAccessNeeds,
    accessApp,
    step,
    setStep,
    notify
  ]);

  useEffect(() => {
    if (accessNeedsLoaded && grantsLoaded && !step) {
      setStep('preparation');

      const grantedAccessNeeds: string[] = [];
      const missingAccessNeeds: MissingAccessNeeds = { required: [], optional: [] };

      for (const [necessity, accessNeeds] of Object.entries<AccessNeed[]>({
        required: requiredAccessNeeds,
        optional: optionalAccessNeeds
      })) {
        for (const accessNeed of accessNeeds) {
          const matchingGrant =
            typeof accessNeed === 'string'
              ? grants.find((g: Grant) => typeof g === 'string' && g === accessNeed)
              : grants.find(
                  (g: Grant) =>
                    typeof g !== 'string' &&
                    g['apods:registeredClass'] === accessNeed['apods:registeredClass'] &&
                    // Every mode in the access need must be in the existing grant.
                    // If the existing grant has more access mode, we will not ask user consent to remove it
                    arrayOf(accessNeed['interop:accessMode']).every(m => arrayOf(g['interop:accessMode']).includes(m))
                );

          if (matchingGrant) {
            grantedAccessNeeds.push(typeof accessNeed === 'string' ? accessNeed : accessNeed.id);
          } else {
            // The keys are the two written just above.
            missingAccessNeeds[necessity as keyof MissingAccessNeeds].push(accessNeed);
          }
        }
      }

      setMissingAccessNeeds(missingAccessNeeds);
      setGrantedAccessNeeds(grantedAccessNeeds);
      setAllowedAccessNeeds(initialConsentSelection(missingAccessNeeds.required));

      // Even when only optional rights changed, the owner must see and
      // explicitly choose them. No automatic optional permission expansion.
      if (hasMissingRequirements(missingAccessNeeds.required, missingAccessNeeds.optional)) {
        setStep('ask');
      } else {
        setStep('upgrade');
      }
    }
  }, [
    accessNeedsLoaded,
    requiredAccessNeeds,
    optionalAccessNeeds,
    grantsLoaded,
    grants,
    setAllowedAccessNeeds,
    setGrantedAccessNeeds,
    setMissingAccessNeeds,
    step,
    setStep
  ]);

  const onRemove = useCallback(() => {
    try {
      notify('app.notification.app_removal_in_progress');
      // This will redirect to the app logout and then back to the applications page
      removeApp({ application });
    } catch (e) {
      notify(`Error on app removal: ${(e as Error).message}`, { type: 'error' });
    }
  }, [removeApp, notify, application]);

  // Without the app's current grants, or after a failed upgrade, there is nothing to wait for.
  if (step === 'error' || grantsError) {
    return <Alert severity="error">{translate('app.message.authorization_verification_failed')}</Alert>;
  }
  if (step !== 'ask') return <ProgressMessage message="app.notification.app_upgrade_progress" />;

  return (
    <SimpleBox
      title={translate('app.page.authorize')}
      icon={<WarningIcon />}
      text={translate('app.helper.authorize_upgrade')}
    >
      {application && (
        <>
          <AppHeader application={application} isTrustedApp={isTrustedApp} />
          <AccessNeedsList
            required
            accessNeeds={missingAccessNeeds.required}
            allowedAccessNeeds={allowedAccessNeeds}
            setAllowedAccessNeeds={setAllowedAccessNeeds}
          />
          <AccessNeedsList
            accessNeeds={missingAccessNeeds.optional}
            allowedAccessNeeds={allowedAccessNeeds}
            setAllowedAccessNeeds={setAllowedAccessNeeds}
          />
        </>
      )}
      <Box display="flex" justifyContent="end">
        <Button variant="contained" color="secondary" onClick={() => setStep('upgrade')} sx={{ ml: 10 }}>
          {translate('app.action.accept')}
        </Button>
        {missingAccessNeeds.required.length === 0 ? (
          <Button
            variant="contained"
            onClick={() => {
              // Ignore any optional toggles the owner previously changed;
              // persist *only* existing grants + new required rights.
              // For this action there are no missing required rights.
              setAllowedAccessNeeds([]);
              setStep('upgrade');
            }}
            sx={{ ml: 1 }}
          >
            {translate('app.action.skip_optional_permissions')}
          </Button>
        ) : (
          <Button variant="contained" onClick={() => setRejectDialogOpen(true)} sx={{ ml: 1 }}>
            {translate('app.action.reject')}
          </Button>
        )}
      </Box>
      <Dialog onClose={() => setRejectDialogOpen(false)} open={rejectDialogOpen}>
        <DialogTitle>{translate('app.message.app_upgrade_cancel')}</DialogTitle>
        <DialogContent>
          <DialogContentText>{translate('app.message.app_upgrade_cancel_description')}</DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button variant="contained" color="secondary" onClick={() => setRejectDialogOpen(false)}>
            {translate('ra.action.cancel')}
          </Button>
          <Button variant="contained" color="error" onClick={onRemove}>
            {translate('app.action.revoke_access')}
          </Button>
        </DialogActions>
      </Dialog>
    </SimpleBox>
  );
};

export default UpgradeScreen;

import { useGetIdentity } from 'react-admin';
import { useQuery } from 'react-query';
import { dashboardApi } from '../pages/SettingsPage/dashboardApi';

/** Whether the logged-in user manages this Pod provider. The backend enforces the same rule on every provider route. */
const useIsProvider = () => {
  const { data: identity } = useGetIdentity();
  const { data } = useQuery(['dashboardRole', identity?.id], () => dashboardApi.getDashboardRole(), {
    enabled: !!identity?.id,
    staleTime: Infinity,
    retry: false
  });
  return data?.isProvider === true;
};

export default useIsProvider;

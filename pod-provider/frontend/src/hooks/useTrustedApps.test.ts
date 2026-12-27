import { describe, expect, jest, jest as mockJest, test } from '@jest/globals';

jest.mock('react-admin', () => ({ useGetList: mockJest.fn() }));
// The hook is called directly here, outside React, so useMemo just computes its value.
jest.mock('react', () => ({
  ...(mockJest.requireActual('react') as object),
  useMemo: (compute: () => unknown) => compute()
}));

// eslint-disable-next-line import-x/first
import { useGetList } from 'react-admin';
// eslint-disable-next-line import-x/first
import useTrustedApps from './useTrustedApps';

const mockedUseGetList = useGetList as unknown as ReturnType<typeof jest.fn>;

describe('useTrustedApps', () => {
  test("gives the trusted apps' ids, which the sign-in approval screen compares with the client_id", () => {
    mockedUseGetList.mockReturnValue({
      data: [
        { id: 'https://app.example/app', 'apods:baseUrl': 'https://app.example' },
        { id: 'https://other.example/app' }
      ],
      isLoading: false
    });
    expect(useTrustedApps()).toEqual(['https://app.example/app', 'https://other.example/app']);
    expect(mockedUseGetList).toHaveBeenCalledWith('TrustedApp', { pagination: { page: 1, perPage: 1000 } });
  });

  test('gives no apps while the directory loads', () => {
    mockedUseGetList.mockReturnValue({ data: undefined, isLoading: true });
    expect(useTrustedApps()).toEqual([]);
  });
});

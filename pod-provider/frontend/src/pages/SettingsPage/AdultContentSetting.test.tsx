import { afterEach, beforeEach, describe, expect, jest, test } from '@jest/globals';
import React from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import AdultContentSetting, { type AdultContentState } from './AdultContentSetting';

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const over: AdultContentState = {
  adultContentEnabled: false,
  adultAge: 'over',
  birthDate: '1990-05-17',
  birthDateChangeableAt: null
};

describe('AdultContentSetting', () => {
  let host: HTMLDivElement;
  let root: Root;
  const onSave = jest.fn<Promise<boolean>, [{ adultContentEnabled?: boolean; birthDate?: string }]>();
  const show = (settings: AdultContentState) =>
    act(() => root.render(<AdultContentSetting settings={settings} saving={false} onSave={onSave} />));
  const toggle = () => host.querySelector('input[type="checkbox"]') as HTMLInputElement;
  const button = (name: string) => [...host.querySelectorAll('button')].find(b => b.textContent === name);

  beforeEach(() => {
    onSave.mockReset().mockResolvedValue(true);
    host = document.body.appendChild(document.createElement('div'));
    root = createRoot(host);
  });
  afterEach(() => {
    act(() => root.unmount());
    host.remove();
  });

  test('without a birth date the switch is locked and the date is asked', async () => {
    show({ ...over, adultAge: 'unknown', birthDate: null });
    expect(toggle().disabled).toBe(true);
    const field = host.querySelector('input[type="date"]') as HTMLInputElement;
    expect(button('Save birth date')!.disabled).toBe(true);
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(field, '1990-05-17');
      field.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await act(async () => button('Save birth date')!.click());
    expect(onSave).toHaveBeenCalledWith({ birthDate: '1990-05-17' });
  });

  test('18 or over: the switch works and the date is shown as it was given', async () => {
    show(over);
    expect(host.textContent).toMatch(/17/);
    expect(host.querySelector('input[type="date"]')).toBeNull();
    await act(async () => toggle().click());
    expect(onSave).toHaveBeenCalledWith({ adultContentEnabled: true });
  });

  test('under 18: the switch is locked, says why, and the date waits out its 48 hours', () => {
    show({
      adultContentEnabled: false,
      adultAge: 'under',
      birthDate: '2012-01-01',
      birthDateChangeableAt: new Date(Date.now() + 3600_000).toISOString()
    });
    expect(toggle().disabled).toBe(true);
    expect(host.textContent).toContain('under 18');
    expect(button('Change')).toBeUndefined();
  });
});

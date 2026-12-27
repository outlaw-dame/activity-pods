// Design tokens from the Figma "dashboard." frames.
const light = {
  page: '#fcfcfc',
  surface: '#fafafa',
  // Plain cards and lists, which are white rather than off-white.
  card: '#ffffff',
  // The bright top edge of a surface.
  shine: '#ffffff',
  dark: '#373737',
  dark75: '#373737bf',
  dark50: '#37373780',
  // Small grey text: Figma's 50% has a contrast of 2.8:1, below the 4.5:1 of WCAG 2.1 AA.
  muted: '#373737b3',
  dark10: '#3737371a',
  dark5: '#3737370d',
  text: '#686868',
  buttonBorder: '#e7e7e7',
  field: '#37373705',
  fieldBorder: '#dddddd',
  success: '#82c754',
  danger: '#f66363',
  // Darker shades for text and icons, with a contrast of at least 4.5:1 (WCAG 2.1 AA).
  successText: '#4c7f2a',
  dangerText: '#c93030',
  danger10: '#f663631a',
  dangerBorder: '#f9d4d4',
  chartPurple: '#8563f6',
  chartPurpleLine: '#8563f626',
  chartPurpleText: '#6a45e8',
  chartBlue: '#6395f6',
  chartBlueLine: '#6395f626',
  chartBlueText: '#2f66d0',
  // The pages before and beside sign-in.
  backdrop:
    'radial-gradient(circle at 14% 10%, rgba(91,87,229,0.12), transparent 45%), linear-gradient(180deg, #f5f7fb 0%, #eef2f9 100%)',
  landing: 'radial-gradient(ellipse at 60% 40%, #e8e0d0 0%, #d4c9b5 40%, #c8bcaa 100%)',
  landingBar: 'rgba(255,255,255,0.7)',
  landingTitle: '#1a1a1a',
  landingText: '#4a4a4a',
  landingIcon: '#5b57e5'
};

type Colors = Record<keyof typeof light, string>;

// The "Dark" mode of the same Figma variables. "dark" is then white: the names say what a color is for in light mode.
const dark: Colors = {
  page: '#141312',
  surface: '#1d1c1b',
  card: '#1d1c1b',
  shine: '#ffffff00',
  dark: '#ffffff',
  dark75: '#ffffffbf',
  dark50: '#ffffff80',
  muted: '#ffffffb3',
  dark10: '#ffffff1a',
  dark5: '#ffffff0d',
  text: '#ffffffb3',
  buttonBorder: '#ffffff2b',
  field: '#ffffff05',
  fieldBorder: '#ffffff40',
  success: '#8cd35c',
  danger: '#f66363',
  successText: '#8cd35c',
  dangerText: '#f97b7b',
  danger10: '#f663631a',
  dangerBorder: '#f6636340',
  chartPurple: '#8384ff',
  chartPurpleLine: '#8384ff40',
  chartPurpleText: '#9b9cff',
  chartBlue: '#6395f6',
  chartBlueLine: '#6395f640',
  chartBlueText: '#7ba5f8',
  backdrop: 'radial-gradient(circle at 14% 10%, rgba(131,132,255,0.12), transparent 45%), #141312',
  landing: 'radial-gradient(ellipse at 60% 40%, #2a2723 0%, #1d1c1b 40%, #141312 100%)',
  landingBar: 'rgba(29,28,27,0.7)',
  landingTitle: '#ffffff',
  landingText: '#ffffffbf',
  landingIcon: '#8384ff'
};

export const palettes = { light, dark };
export type Mode = keyof typeof palettes;

const names = Object.keys(light) as (keyof Colors)[];

/** Each color as a CSS variable, which config/colorMode.ts sets: they change with the mode, also in styles made once. */
export const colors = Object.fromEntries(names.map(name => [name, `var(--pod-${name})`])) as Colors;

export const applyColors = (mode: Mode, root: HTMLElement) => {
  for (const name of names) root.style.setProperty(`--pod-${name}`, palettes[mode][name]);
  root.style.colorScheme = mode;
};

export const radii = { control: '8px', card: '24px' };

// Söhne and Butler are commercial fonts: they are used when available, with fallbacks otherwise.
export const fonts = {
  body: '"Söhne", "Soehne", "Helvetica Neue", Helvetica, Arial, sans-serif',
  wordmark: '"Butler", "Didot", "Bodoni 72", "Playfair Display", Georgia, serif'
};

export const surfaceSx = {
  backgroundColor: colors.surface,
  border: `1px solid ${colors.dark10}`,
  borderRadius: radii.card,
  boxShadow: `0 1.5px 2px 0 ${colors.dark5}, inset 0 2.5px 0 0 ${colors.shine}`
};

export const fieldSx = {
  '& .MuiOutlinedInput-root': {
    borderRadius: radii.control,
    backgroundColor: colors.field,
    fontSize: 13,
    fontWeight: 500,
    color: colors.text,
    '& fieldset': { borderColor: colors.fieldBorder },
    '&:hover fieldset': { borderColor: colors.dark50 },
    '&.Mui-focused fieldset': { borderColor: 'primary.main', borderWidth: 1 }
  },
  '& .MuiOutlinedInput-input': { py: '8px', height: 18 }
};

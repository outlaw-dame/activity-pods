// Design tokens from the Figma "dashboard." frames.
export const colors = {
  page: '#fcfcfc',
  surface: '#fafafa',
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
  dangerBorder: '#f9d4d4'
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
  boxShadow: `0 1.5px 2px 0 ${colors.dark5}, inset 0 2.5px 0 0 #fff`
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

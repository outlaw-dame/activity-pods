import { createTheme, darken, getContrastRatio, lighten } from '@mui/material/styles';
import { defaultTheme as raTheme } from 'react-admin';
import { grey } from '@mui/material/colors';
import { colors, fonts, palettes, radii } from './tokens';
import type { Mode } from './tokens';
import type { CSSObject } from '@mui/material/styles';

// The theme's own palette colour, and the react-admin components it styles, which MUI's types don't know of.
declare module '@mui/material/styles' {
  interface Palette {
    black: Palette['primary'];
  }
  interface PaletteOptions {
    black?: PaletteOptions['primary'];
  }
  interface Components<Theme = unknown> {
    RaCreateButton?: { styleOverrides?: { root?: CSSObject } };
    RaToolbar?: { styleOverrides?: { root?: CSSObject } };
    RaSimpleForm?: { styleOverrides?: { root?: CSSObject } };
  }
}
declare module '@mui/material/Button' {
  interface ButtonPropsColorOverrides {
    black: true;
  }
}

const muiTheme = createTheme();
// An unset or invalid colour makes createTheme and darken throw, which leaves the whole app blank.
const COLOR = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
const configColor = (value: unknown, fallback: string): string =>
  typeof value === 'string' && COLOR.test(value.trim()) ? value.trim() : fallback;
const primaryColor = configColor(CONFIG.COLOR_PRIMARY, '#7954f5');
const secondaryColor = configColor(CONFIG.COLOR_SECONDARY, '#373737');
const fontFamily = fonts.body;

/** The Pod provider's own color, made lighter where it would be hard to read on a dark surface. */
const onDark = (color: string): string => {
  for (let step = 0; step < 20; step += 1) {
    const lighter = lighten(color, step / 20);
    if (getContrastRatio(lighter, palettes.dark.surface) >= 4.5) return lighter;
  }
  return '#fff';
};

const makeTheme = (mode: Mode) => {
  const dark = mode === 'dark';
  const palette = palettes[mode];
  // The design has its own lighter purple for dark mode, and white in place of the dark grey.
  const primary = dark ? (primaryColor.toLowerCase() === '#7954f5' ? '#8384ff' : onDark(primaryColor)) : primaryColor;
  const secondary = dark
    ? secondaryColor.toLowerCase() === '#373737'
      ? '#ffffff'
      : onDark(secondaryColor)
    : secondaryColor;
  return createTheme({
    ...raTheme,
    palette: {
      mode,
      primary: {
        main: primary,
        ...(dark && { dark: primary })
      },
      secondary: {
        main: secondary,
        ...(dark && { dark: darken(secondary, 0.15) })
      },
      ...(dark && {
        error: { main: palette.danger, dark: darken(palette.danger, 0.1) },
        success: { main: palette.success, dark: darken(palette.success, 0.1) },
        contrastThreshold: 4.5
      }),
      black: {
        main: dark ? '#fff' : '#000'
      },
      text: {
        primary: palette.dark
      },
      background: {
        default: palette.page,
        paper: palette.card
      }
    },
    typography: {
      fontFamily,
      h1: {
        fontFamily,
        fontSize: 48,
        fontStyle: 'normal',
        fontWeight: 'normal',
        lineHeight: '70px',
        [muiTheme.breakpoints.down('sm')]: {
          fontSize: 32,
          lineHeight: '46px'
        }
      },
      h2: {
        fontFamily,
        fontSize: 20,
        fontStyle: 'normal',
        fontWeight: 500,
        lineHeight: 1.3
      },
      h3: {
        fontFamily,
        fontSize: 20,
        fontStyle: 'normal',
        fontWeight: 500,
        lineHeight: 1.3
      },

      h4: {
        fontFamily,
        fontSize: 18,
        fontStyle: 'normal',
        fontWeight: 500,
        lineHeight: 1.35
      },
      h6: {
        fontFamily,
        fontSize: 16,
        fontStyle: 'normal',
        fontWeight: 500,
        lineHeight: 1.3
      },
      subtitle1: {
        fontFamily,
        fontSize: 12,
        lineHeight: '14px'
      },
      subtitle2: {
        fontFamily,
        fontSize: 12,
        fontStyle: 'normal',
        fontWeight: 'normal',
        lineHeight: '14px',
        textTransform: 'uppercase'
      },
      body1: {
        fontFamily,
        fontSize: 16,
        fontStyle: 'normal',
        fontWeight: 'normal',
        lineHeight: '19px'
      },
      body2: {
        fontFamily,
        fontSize: 14,
        fontStyle: 'normal',
        fontWeight: 'normal',
        lineHeight: '16px'
      },
      button: {
        fontFamily,
        fontSize: 13,
        fontStyle: 'normal',
        fontWeight: 500,
        lineHeight: '18px',
        textTransform: 'none'
      }
    },
    components: {
      ...raTheme.components,
      MuiTextField: {
        ...raTheme.components?.MuiTextField,
        defaultProps: { ...raTheme.components?.MuiTextField?.defaultProps, variant: 'outlined' }
      },
      MuiFormControl: {
        defaultProps: { ...raTheme.components?.MuiFormControl?.defaultProps, variant: 'outlined' }
      },
      MuiButton: {
        styleOverrides: {
          root: {
            borderRadius: radii.control,
            // Grows with a label that wraps, but isn't stretched by a taller neighbour in the same row.
            height: 'fit-content',
            minHeight: 36,
            minWidth: 64
          },
          // In dark mode the lighter colors take dark text, except the main button, which keeps its own color.
          contained: {
            ...(!dark && { color: '#fff' }),
            boxShadow: 'none',
            '&:hover': {
              boxShadow: 'none',
              ...(!dark && { color: '#FFFFFF' })
            }
          },
          ...(dark && {
            containedPrimary: {
              color: '#fff',
              backgroundColor: primaryColor,
              '&:hover': { backgroundColor: darken(primaryColor, 0.2) }
            }
          }),
          outlined: {
            backgroundColor: 'transparent',
            borderColor: colors.buttonBorder,
            color: colors.dark75,
            '&:hover': {
              backgroundColor: colors.dark5,
              borderColor: colors.fieldBorder,
              color: colors.dark
            },
            '&:focus-visible': {
              outline: `2px solid ${dark ? primary : darken(primaryColor, 0.2)}`,
              outlineOffset: 2
            },
            '&.Mui-disabled': {
              borderColor: dark ? palette.dark10 : grey[300],
              color: grey[500]
            }
          }
        }
      },
      MuiAvatar: {
        styleOverrides: {
          colorDefault: {
            backgroundColor: colors.dark5,
            color: colors.text
          }
        }
      },
      MuiCard: {
        styleOverrides: {
          root: {
            backgroundColor: colors.surface,
            border: `1px solid ${colors.dark10}`,
            borderRadius: radii.card,
            boxShadow: `0 1.5px 2px 0 ${colors.dark5}, inset 0 2.5px 0 0 ${colors.shine}`
          }
        }
      },
      MuiPaper: {
        styleOverrides: {
          // Without the lighter veil that MUI lays over raised papers in dark mode.
          root: {
            backgroundImage: 'none'
          },
          outlined: {
            borderRadius: radii.control
          }
        }
      },
      MuiAccordion: {
        styleOverrides: {
          rounded: {
            '&:first-of-type': {
              borderTopLeftRadius: radii.control,
              borderTopRightRadius: radii.control
            },
            '&:last-of-type': {
              borderBottomLeftRadius: radii.control,
              borderBottomRightRadius: radii.control
            }
          }
        }
      },
      MuiOutlinedInput: {
        styleOverrides: {
          root: {
            borderRadius: radii.control
          }
        }
      },
      MuiInputLabel: {
        styleOverrides: {
          root: {
            '&.Mui-focused': {
              color: dark ? primary : darken(primaryColor, 0.5) // Darker color for better contrast (WCAG 2.1 standards)
            },
            '&.Mui-disabled': {
              color: dark ? grey[500] : grey[700]
            }
          }
        }
      },
      MuiListItemText: {
        styleOverrides: {
          secondary: {
            color: dark ? grey[400] : grey[800] // Improve contrast of the grey activityPub identifiers (WCAG 2.1 standards)
          }
        }
      },
      MuiFormHelperText: {
        styleOverrides: {
          root: {
            color: dark ? grey[400] : grey[900],
            '&.Mui-disabled': {
              color: dark ? grey[500] : grey[700]
            }
          }
        }
      },
      MuiAlert: {
        styleOverrides: {
          root: {
            borderRadius: radii.control
          },
          message: {
            paddingTop: 11
          }
        }
      },
      MuiIconButton: {
        styleOverrides: {
          root: {
            padding: 8,
            paddingRight: 0
          }
        }
      },
      MuiScopedCssBaseline: {
        styleOverrides: {
          root: {
            backgroundColor: 'unset'
          }
        }
      },
      RaCreateButton: {
        styleOverrides: {
          root: {
            '&.RaCreateButton-floating': {
              backgroundColor: secondary,
              bottom: 80
            }
          }
        }
      },
      RaToolbar: {
        styleOverrides: {
          root: {
            '&.RaToolbar-mobileToolbar': {
              bottom: 56
            }
          }
        }
      },
      // Remove the large padding for the toolbar on mobile
      RaSimpleForm: {
        styleOverrides: {
          root: {
            [muiTheme.breakpoints.down('sm')]: {
              paddingBottom: 0,
              marginBottom: 68
            }
          }
        }
      }
    }
  });
};

export const themes = { light: makeTheme('light'), dark: makeTheme('dark') };

/**
 * The texts of the account mails, in every language the provider speaks. Add a language by adding its key to each
 * text; one that is missing is sent in English (utils/mail-language.mts).
 *
 * Texts for mail-notifications.notify are Handlebars templates: anything a person or an app wrote goes in as a
 * parameter ({{name}}), never into the text, so it is escaped and never compiled.
 */
import { mailDate } from './mail-language.mts';
import type { Translations } from './mail-language.mts';

/** Where the provider's moderators see reports, on the Pod's website. */
const MODERATION_PAGE = '/settings/provider/moderation';

export interface MailTexts {
  title: Translations;
  content: Translations;
}

export function passkeyMail(change: 'added' | 'removed', at: number): MailTexts {
  if (change === 'added') {
    return {
      title: {
        en: 'A passkey was added to your account',
        fr: "Une clé d'accès a été ajoutée à votre compte",
        es: 'Se añadió una clave de acceso a tu cuenta',
        pt: 'Uma chave de acesso foi adicionada à sua conta',
        ja: 'アカウントにパスキーが追加されました'
      },
      content: {
        en: `A new passkey was added to your account on ${mailDate(at, 'en')}. If you did not add it, reset your password from the sign-in page: a reset signs out every session and removes every passkey.`,
        fr: `Une nouvelle clé d'accès a été ajoutée à votre compte le ${mailDate(at, 'fr')}. Si ce n'est pas vous, réinitialisez votre mot de passe depuis la page de connexion : cela ferme toutes les sessions et supprime toutes les clés d'accès.`,
        es: `Se añadió una nueva clave de acceso a tu cuenta el ${mailDate(at, 'es')}. Si no fuiste tú, restablece tu contraseña desde la página de inicio de sesión: así se cierran todas las sesiones y se quitan todas las claves de acceso.`,
        pt: `Uma nova chave de acesso foi adicionada à sua conta em ${mailDate(at, 'pt')}. Se não foi você, redefina sua senha na página de login: isso encerra todas as sessões e remove todas as chaves de acesso.`,
        ja: `${mailDate(at, 'ja')}に、アカウントに新しいパスキーが追加されました。心当たりがない場合は、サインインページからパスワードを再設定してください。再設定すると、すべてのセッションがサインアウトされ、すべてのパスキーが削除されます。`
      }
    };
  }
  return {
    title: {
      en: 'A passkey was removed from your account',
      fr: "Une clé d'accès a été supprimée de votre compte",
      es: 'Se quitó una clave de acceso de tu cuenta',
      pt: 'Uma chave de acesso foi removida da sua conta',
      ja: 'アカウントからパスキーが削除されました'
    },
    content: {
      en: `A passkey was removed from your account on ${mailDate(at, 'en')}. Sessions started with it have been signed out. If you did not remove it, reset your password from the sign-in page.`,
      fr: `Une clé d'accès a été supprimée de votre compte le ${mailDate(at, 'fr')}. Les sessions ouvertes avec elle ont été fermées. Si ce n'est pas vous, réinitialisez votre mot de passe depuis la page de connexion.`,
      es: `Se quitó una clave de acceso de tu cuenta el ${mailDate(at, 'es')}. Se cerraron las sesiones iniciadas con ella. Si no fuiste tú, restablece tu contraseña desde la página de inicio de sesión.`,
      pt: `Uma chave de acesso foi removida da sua conta em ${mailDate(at, 'pt')}. As sessões iniciadas com ela foram encerradas. Se não foi você, redefina sua senha na página de login.`,
      ja: `${mailDate(at, 'ja')}に、アカウントからパスキーが削除されました。このパスキーで開始したセッションはサインアウトされました。心当たりがない場合は、サインインページからパスワードを再設定してください。`
    }
  };
}

/** Takes the parameter `name`: what the owner called the app password. */
export function appPasswordMail(change: 'added' | 'removed', at: number): MailTexts {
  if (change === 'added') {
    return {
      title: {
        en: 'An app password was added to your account',
        fr: "Un mot de passe d'application a été ajouté à votre compte",
        es: 'Se añadió una contraseña de aplicación a tu cuenta',
        pt: 'Uma senha de aplicativo foi adicionada à sua conta',
        ja: 'アカウントにアプリパスワードが追加されました'
      },
      content: {
        en: `An app password named "{{name}}" was added to your account on ${mailDate(at, 'en')}. If you did not add it, reset your password from the sign-in page: a reset signs out every session and removes every app password.`,
        fr: `Un mot de passe d'application nommé « {{name}} » a été ajouté à votre compte le ${mailDate(at, 'fr')}. Si ce n'est pas vous, réinitialisez votre mot de passe depuis la page de connexion : cela ferme toutes les sessions et supprime tous les mots de passe d'application.`,
        es: `Se añadió a tu cuenta una contraseña de aplicación llamada «{{name}}» el ${mailDate(at, 'es')}. Si no fuiste tú, restablece tu contraseña desde la página de inicio de sesión: así se cierran todas las sesiones y se quitan todas las contraseñas de aplicación.`,
        pt: `Uma senha de aplicativo chamada "{{name}}" foi adicionada à sua conta em ${mailDate(at, 'pt')}. Se não foi você, redefina sua senha na página de login: isso encerra todas as sessões e remove todas as senhas de aplicativo.`,
        ja: `${mailDate(at, 'ja')}に、アカウントに「{{name}}」という名前のアプリパスワードが追加されました。心当たりがない場合は、サインインページからパスワードを再設定してください。再設定すると、すべてのセッションがサインアウトされ、すべてのアプリパスワードが削除されます。`
      }
    };
  }
  return {
    title: {
      en: 'An app password was removed',
      fr: "Un mot de passe d'application a été supprimé",
      es: 'Se quitó una contraseña de aplicación',
      pt: 'Uma senha de aplicativo foi removida',
      ja: 'アプリパスワードが削除されました'
    },
    content: {
      en: `The app password named "{{name}}" was removed on ${mailDate(at, 'en')}, and apps using it were signed out.`,
      fr: `Le mot de passe d'application nommé « {{name}} » a été supprimé le ${mailDate(at, 'fr')}, et les applications qui l'utilisaient ont été déconnectées.`,
      es: `La contraseña de aplicación llamada «{{name}}» se quitó el ${mailDate(at, 'es')}, y se cerró la sesión de las aplicaciones que la usaban.`,
      pt: `A senha de aplicativo chamada "{{name}}" foi removida em ${mailDate(at, 'pt')}, e os aplicativos que a usavam foram desconectados.`,
      ja: `${mailDate(at, 'ja')}に、「{{name}}」という名前のアプリパスワードが削除され、使用していたアプリはサインアウトされました。`
    }
  };
}

/** Sent as it is, not through a template. */
export function verificationCodeMail(code: string, minutes: number, instanceName: string): MailTexts {
  return {
    title: {
      en: `${code} is your ${instanceName} code`,
      fr: `${code} est votre code ${instanceName}`,
      es: `${code} es tu código de ${instanceName}`,
      pt: `${code} é o seu código do ${instanceName}`,
      ja: `${instanceName}のコード: ${code}`
    },
    content: {
      en: `Your verification code is ${code}. It works for ${minutes} minutes.\n\nIf you did not create an account, you can ignore this email.`,
      fr: `Votre code de vérification est ${code}. Il est valable ${minutes} minutes.\n\nSi vous n'avez pas créé de compte, vous pouvez ignorer cet e-mail.`,
      es: `Tu código de verificación es ${code}. Sirve durante ${minutes} minutos.\n\nSi no creaste una cuenta, puedes ignorar este correo.`,
      pt: `Seu código de verificação é ${code}. Ele vale por ${minutes} minutos.\n\nSe você não criou uma conta, pode ignorar este e-mail.`,
      ja: `確認コードは${code}です。${minutes}分間有効です。\n\nアカウントを作成していない場合は、このメールを無視してください。`
    }
  };
}

/** Sent as it is, not through a template. */
export function passwordResetMail(username: string, resetUrl: string): MailTexts {
  return {
    title: {
      en: `Password reset for ${username} account`,
      fr: `Réinitialisation du mot de passe du compte ${username}`,
      es: `Restablecer la contraseña de la cuenta ${username}`,
      pt: `Redefinição de senha da conta ${username}`,
      ja: `アカウント${username}のパスワード再設定`
    },
    content: {
      en: `Hello ${username},\n\nIn order to reset your password, please click on the link below:\n\n${resetUrl}\n\nIf you did not request a password reset, please ignore this message.`,
      fr: `Bonjour ${username},\n\nPour réinitialiser votre mot de passe, veuillez cliquer sur le lien ci-dessous :\n\n${resetUrl}\n\nSi vous n'avez pas fait une telle demande, vous pouvez ignorer ce message.`,
      es: `Hola, ${username}:\n\nPara restablecer tu contraseña, abre este enlace:\n\n${resetUrl}\n\nSi no lo pediste, puedes ignorar este mensaje.`,
      pt: `Olá, ${username}!\n\nPara redefinir sua senha, abra este link:\n\n${resetUrl}\n\nSe você não pediu isso, pode ignorar esta mensagem.`,
      ja: `${username}様\n\nパスワードを再設定するには、次のリンクを開いてください:\n\n${resetUrl}\n\n心当たりがない場合は、このメールを無視してください。`
    }
  };
}

/** Sent as it is, not through a template. `did` is plain text already. The title is logged: never the code. */
export function identityCodeMail(did: string, code: string, minutes: number): MailTexts {
  return {
    title: {
      en: 'Your code to change your ATProto identity',
      fr: 'Votre code pour modifier votre identité ATProto',
      es: 'Tu código para cambiar tu identidad de ATProto',
      pt: 'Seu código para alterar sua identidade ATProto',
      ja: 'ATProtoアイデンティティを変更するためのコード'
    },
    content: {
      en: `Someone signed in to your account with your password asked this host to sign a change to your ATProto identity ${did}. To go on, use this code within ${minutes} minutes: ${code}\n\nIf this was not you, do not share the code, and change your password now.`,
      fr: `Quelqu'un qui s'est connecté à votre compte avec votre mot de passe a demandé à cet hébergeur de signer une modification de votre identité ATProto ${did}. Pour continuer, utilisez ce code dans les ${minutes} minutes : ${code}\n\nSi ce n'était pas vous, ne communiquez pas ce code et changez votre mot de passe tout de suite.`,
      es: `Alguien que inició sesión en tu cuenta con tu contraseña pidió a este proveedor que firmara un cambio en tu identidad de ATProto ${did}. Para continuar, usa este código antes de ${minutes} minutos: ${code}\n\nSi no fuiste tú, no compartas el código y cambia tu contraseña ahora mismo.`,
      pt: `Alguém que entrou na sua conta com a sua senha pediu a este provedor que assinasse uma mudança na sua identidade ATProto ${did}. Para continuar, use este código em até ${minutes} minutos: ${code}\n\nSe não foi você, não compartilhe o código e troque sua senha agora mesmo.`,
      ja: `あなたのパスワードでアカウントにサインインした人が、ATProtoアイデンティティ${did}の変更への署名をこのプロバイダーに依頼しました。続けるには、${minutes}分以内にこのコードを使ってください: ${code}\n\n心当たりがない場合は、コードを誰にも教えず、今すぐパスワードを変更してください。`
    }
  };
}

export interface IdentityChange {
  did: string;
  kind: string;
  status: string;
  /** Overridden by a key with more authority, for a change that failed. */
  nullified?: boolean;
  purpose?: string;
  endpoint?: string;
  handle?: string;
  /** Until when a key of the owner's can undo the change; null when none can. */
  undoUntil?: string | null;
}

/** Every value is plain text already: no markup, no Handlebars braces. */
export function identityChangeTexts(change: IdentityChange): MailTexts {
  const texts = identityChange(change);
  const { undoUntil, status, kind } = change;
  let more: Translations | null = null;
  if (undoUntil) {
    more = {
      en: ` If you did not ask for this, a rotation key of yours that ranks above this host's can undo it until ${undoUntil}.`,
      fr: ` Si vous ne l'avez pas demandé, une clé de rotation à vous, placée au-dessus de celle de cet hébergeur, peut l'annuler jusqu'au ${mailDate(undoUntil, 'fr')}.`,
      es: ` Si no lo pediste, una clave de rotación tuya que esté por encima de la de este proveedor puede deshacerlo hasta el ${mailDate(undoUntil, 'es')}.`,
      pt: ` Se você não pediu isso, uma chave de rotação sua que esteja acima da deste provedor pode desfazer a mudança até ${mailDate(undoUntil, 'pt')}.`,
      ja: ` 心当たりがない場合は、${mailDate(undoUntil, 'ja')}まで、このプロバイダーより上位にあるあなたのローテーションキーで取り消せます。`
    };
  } else if (status === 'confirmed' && kind === 'add-recovery-key') {
    more = {
      en: ' If you did not add this key, change your password now: only the holder of this key can remove it.',
      fr: " Si vous n'avez pas ajouté cette clé, changez votre mot de passe tout de suite : seule la personne qui la détient peut la retirer.",
      es: ' Si no añadiste esta clave, cambia tu contraseña ahora mismo: solo quien la tiene puede quitarla.',
      pt: ' Se você não adicionou esta chave, troque sua senha agora mesmo: só quem tem a chave pode removê-la.',
      ja: ' このキーを追加した心当たりがない場合は、今すぐパスワードを変更してください。このキーを削除できるのは、キーの持ち主だけです。'
    };
  }
  if (!more) return texts;
  return {
    title: texts.title,
    content: Object.fromEntries(Object.entries(texts.content).map(([locale, text]) => [locale, text + more[locale]]))
  };
}

function identityChange({ did, kind, status, nullified, purpose, endpoint, handle }: IdentityChange): MailTexts {
  if (status === 'signed') {
    return {
      title: {
        en: 'This host signed a change to your identity',
        fr: 'Cet hébergeur a signé une modification de votre identité',
        es: 'Este proveedor firmó un cambio en tu identidad',
        pt: 'Este provedor assinou uma mudança na sua identidade',
        ja: 'このプロバイダーがアイデンティティの変更に署名しました'
      },
      content: {
        en: `At your request (with the code mailed to you), this host signed a change to ${did} (${kind}). It takes effect once it is submitted to the PLC directory. If you did not ask for this, change your password now.`,
        fr: `À votre demande (avec le code reçu par e-mail), cet hébergeur a signé une modification de ${did} (${kind}). Elle prendra effet une fois envoyée à l'annuaire PLC. Si vous ne l'avez pas demandée, changez votre mot de passe tout de suite.`,
        es: `A petición tuya (con el código que recibiste por correo), este proveedor firmó un cambio en ${did} (${kind}). Tendrá efecto cuando se envíe al directorio PLC. Si no lo pediste, cambia tu contraseña ahora mismo.`,
        pt: `A seu pedido (com o código enviado por e-mail), este provedor assinou uma mudança em ${did} (${kind}). Ela passa a valer quando for enviada ao diretório PLC. Se você não pediu isso, troque sua senha agora mesmo.`,
        ja: `ご依頼により（メールでお送りしたコードを使用）、このプロバイダーは${did}の変更（${kind}）に署名しました。PLCディレクトリに送信されると有効になります。心当たりがない場合は、今すぐパスワードを変更してください。`
      }
    };
  }
  if (status === 'failed') {
    return {
      title: {
        en: 'A change to your identity was not applied',
        fr: "Une modification de votre identité n'a pas été appliquée",
        es: 'No se aplicó un cambio en tu identidad',
        pt: 'Uma mudança na sua identidade não foi aplicada',
        ja: 'アイデンティティの変更は適用されませんでした'
      },
      content: nullified
        ? {
            en: `A change to ${did} (${kind}) was overridden by a higher-authority key.`,
            fr: `Une modification de ${did} (${kind}) a été remplacée par une clé d'autorité supérieure.`,
            es: `Una clave con más autoridad anuló un cambio en ${did} (${kind}).`,
            pt: `Uma chave com mais autoridade anulou uma mudança em ${did} (${kind}).`,
            ja: `${did}の変更（${kind}）は、より上位のキーによって取り消されました。`
          }
        : {
            en: `A change to ${did} (${kind}) was not accepted by the PLC directory. Nothing changed.`,
            fr: `L'annuaire PLC n'a pas accepté une modification de ${did} (${kind}). Rien n'a changé.`,
            es: `El directorio PLC no aceptó un cambio en ${did} (${kind}). No cambió nada.`,
            pt: `O diretório PLC não aceitou uma mudança em ${did} (${kind}). Nada mudou.`,
            ja: `${did}の変更（${kind}）はPLCディレクトリに受け入れられませんでした。何も変更されていません。`
          }
    };
  }
  switch (kind) {
    case 'genesis':
      return {
        title: {
          en: 'Your ATProto identity was created',
          fr: 'Votre identité ATProto a été créée',
          es: 'Se creó tu identidad de ATProto',
          pt: 'Sua identidade ATProto foi criada',
          ja: 'ATProtoアイデンティティが作成されました'
        },
        content: {
          en: `Your identity ${did} was registered in the PLC directory.`,
          fr: `Votre identité ${did} a été enregistrée dans l'annuaire PLC.`,
          es: `Tu identidad ${did} se registró en el directorio PLC.`,
          pt: `Sua identidade ${did} foi registrada no diretório PLC.`,
          ja: `アイデンティティ${did}がPLCディレクトリに登録されました。`
        }
      };
    case 'add-recovery-key':
    case 'append-user-key':
      return {
        title: {
          en: 'A key of yours was added to your identity',
          fr: 'Une de vos clés a été ajoutée à votre identité',
          es: 'Se añadió una clave tuya a tu identidad',
          pt: 'Uma chave sua foi adicionada à sua identidade',
          ja: 'アイデンティティにあなたのキーが追加されました'
        },
        content:
          kind === 'add-recovery-key'
            ? {
                en: `A rotation key of yours now ranks above this host's key on ${did}.`,
                fr: `Une clé de rotation à vous est maintenant placée au-dessus de celle de cet hébergeur sur ${did}.`,
                es: `Una clave de rotación tuya está ahora por encima de la de este proveedor en ${did}.`,
                pt: `Uma chave de rotação sua agora está acima da chave deste provedor em ${did}.`,
                ja: `${did}で、あなたのローテーションキーがこのプロバイダーのキーより上位になりました。`
              }
            : {
                en: `A rotation key of yours was added to ${did}, ranked after this host's key.`,
                fr: `Une clé de rotation à vous a été ajoutée à ${did}, placée après celle de cet hébergeur.`,
                es: `Se añadió una clave de rotación tuya a ${did}, por debajo de la de este proveedor.`,
                pt: `Uma chave de rotação sua foi adicionada a ${did}, abaixo da chave deste provedor.`,
                ja: `${did}に、このプロバイダーのキーより下位として、あなたのローテーションキーが追加されました。`
              }
      };
    case 'replace-recovery-key':
      return {
        title: {
          en: 'A key of yours was replaced',
          fr: 'Une de vos clés a été remplacée',
          es: 'Se reemplazó una clave tuya',
          pt: 'Uma chave sua foi substituída',
          ja: 'あなたのキーが置き換えられました'
        },
        content: {
          en: `${did} has a new rotation key in place of one of yours. The replaced key no longer has any authority over it.`,
          fr: `${did} a une nouvelle clé de rotation à la place d'une des vôtres. La clé remplacée n'a plus aucune autorité sur elle.`,
          es: `${did} tiene una nueva clave de rotación en lugar de una de las tuyas. La clave reemplazada ya no tiene ninguna autoridad sobre ella.`,
          pt: `${did} tem uma nova chave de rotação no lugar de uma das suas. A chave substituída não tem mais nenhuma autoridade sobre a identidade.`,
          ja: `${did}で、あなたのキーの1つが新しいローテーションキーに置き換えられました。置き換えられたキーには、もう何の権限もありません。`
        }
      };
    case 'rotate-provider-key':
      return {
        title: {
          en: 'This provider rotated one of its keys',
          fr: 'Ce fournisseur a renouvelé une de ses clés',
          es: 'Este proveedor renovó una de sus claves',
          pt: 'Este provedor renovou uma de suas próprias chaves',
          ja: 'このプロバイダーが自身のキーを更新しました'
        },
        content: {
          en: `This provider replaced its own ${purpose} key for ${did}.`,
          fr: `Ce fournisseur a remplacé sa propre clé (${purpose}) pour ${did}.`,
          es: `Este proveedor reemplazó su propia clave (${purpose}) de ${did}.`,
          pt: `Este provedor substituiu a própria chave (${purpose}) de ${did}.`,
          ja: `このプロバイダーは、${did}の自身のキー（${purpose}）を置き換えました。`
        }
      };
    case 'move-pds':
      return {
        title: {
          en: 'Your identity points to a new host',
          fr: 'Votre identité pointe vers un nouvel hébergeur',
          es: 'Tu identidad apunta a un nuevo proveedor',
          pt: 'Sua identidade aponta para um novo provedor',
          ja: 'アイデンティティの参照先が新しいプロバイダーになりました'
        },
        content: {
          en: `${did} now points to the PDS at ${endpoint}.`,
          fr: `${did} pointe maintenant vers le PDS à l'adresse ${endpoint}.`,
          es: `${did} apunta ahora al PDS en ${endpoint}.`,
          pt: `${did} agora aponta para o PDS em ${endpoint}.`,
          ja: `${did}の参照先は、${endpoint}のPDSになりました。`
        }
      };
    case 'update-handle':
      return {
        title: {
          en: 'Your handle changed',
          fr: 'Votre identifiant a changé',
          es: 'Tu nombre de usuario cambió',
          pt: 'Seu nome de usuário mudou',
          ja: 'ハンドルが変更されました'
        },
        content: {
          en: `The handle of ${did} is now ${handle}.`,
          fr: `L'identifiant de ${did} est maintenant ${handle}.`,
          es: `El nombre de usuario de ${did} es ahora ${handle}.`,
          pt: `O nome de usuário de ${did} agora é ${handle}.`,
          ja: `${did}のハンドルは${handle}になりました。`
        }
      };
    case 'publish-kem-key':
      return {
        title: {
          en: 'Your identity has a key for private spaces',
          fr: 'Votre identité a une clé pour les espaces privés',
          es: 'Tu identidad tiene una clave para espacios privados',
          pt: 'Sua identidade tem uma chave para espaços privados',
          ja: 'アイデンティティに非公開スペース用のキーが追加されました'
        },
        content: {
          en: `This host added its encryption key for private spaces (atproto_kem) to ${did}. It signs nothing and changes nothing else.`,
          fr: `Cet hébergeur a ajouté à ${did} sa clé de chiffrement pour les espaces privés (atproto_kem). Elle ne signe rien et ne change rien d'autre.`,
          es: `Este proveedor añadió a ${did} su clave de cifrado para espacios privados (atproto_kem). No firma nada ni cambia nada más.`,
          pt: `Este provedor adicionou a ${did} sua chave de criptografia para espaços privados (atproto_kem). Ela não assina nada e não muda mais nada.`,
          ja: `このプロバイダーは、非公開スペース用の暗号化キー（atproto_kem）を${did}に追加しました。このキーは何にも署名せず、ほかには何も変更しません。`
        }
      };
    case 'tombstone':
      return {
        title: {
          en: 'Your staging identity was retired',
          fr: 'Votre identité de test a été retirée',
          es: 'Se retiró tu identidad de pruebas',
          pt: 'Sua identidade de teste foi desativada',
          ja: 'テスト用のアイデンティティが廃止されました'
        },
        content: {
          en: `This staging provider retired ${did} in the PLC directory before its data was wiped. The DID no longer resolves.`,
          fr: `Ce fournisseur de test a retiré ${did} de l'annuaire PLC avant l'effacement de ses données. Le DID ne mène plus nulle part.`,
          es: `Este proveedor de pruebas retiró ${did} del directorio PLC antes de borrar sus datos. El DID ya no lleva a ningún sitio.`,
          pt: `Este provedor de teste desativou ${did} no diretório PLC antes de apagar os dados. O DID não leva mais a lugar nenhum.`,
          ja: `このテスト用プロバイダーは、データを消去する前に、PLCディレクトリで${did}を廃止しました。このDIDはもう使えません。`
        }
      };
    default:
      return {
        title: {
          en: 'Your identity changed',
          fr: 'Votre identité a changé',
          es: 'Tu identidad cambió',
          pt: 'Sua identidade mudou',
          ja: 'アイデンティティが変更されました'
        },
        content: {
          en: `An operation was applied to ${did}.`,
          fr: `Une opération a été appliquée à ${did}.`,
          es: `Se aplicó una operación a ${did}.`,
          pt: `Uma operação foi aplicada a ${did}.`,
          ja: `${did}に操作が適用されました。`
        }
      };
  }
}

/** The moderation decisions a person is told about. */
const STRIKE_TEXTS = {
  'moderation.post.removed': {
    title: {
      en: 'A post of yours was removed',
      fr: 'Une de vos publications a été supprimée',
      es: 'Se eliminó una publicación tuya',
      pt: 'Um post seu foi removido',
      ja: 'あなたの投稿が削除されました'
    },
    content: {
      en: "This server's moderators removed one of your posts. You can appeal within 20 days, but a removed post can't be restored.",
      fr: 'Les modérateurs de ce serveur ont supprimé une de vos publications. Vous pouvez faire appel dans les 20 jours, mais une publication supprimée ne peut pas être rétablie.',
      es: 'El equipo de moderación de este servidor eliminó una de tus publicaciones. Puedes apelar en los próximos 20 días, pero una publicación eliminada no se puede recuperar.',
      pt: 'A moderação deste servidor removeu um dos seus posts. Você pode recorrer em até 20 dias, mas um post removido não pode ser restaurado.',
      ja: 'このサーバーのモデレーターが、あなたの投稿を1件削除しました。20日以内に異議を申し立てられますが、削除された投稿は復元できません。'
    }
  },
  'moderation.space.hidden': {
    title: {
      en: 'A space of yours was hidden',
      fr: 'Un de vos espaces a été masqué',
      es: 'Se ocultó un espacio tuyo',
      pt: 'Um espaço seu foi ocultado',
      ja: 'あなたのスペースが非表示になりました'
    },
    content: {
      en: "This server's moderators hid a space you run. Its members can't read it until it is shown again. You can appeal within 20 days.",
      fr: "Les modérateurs de ce serveur ont masqué un espace que vous gérez. Ses membres ne peuvent plus le lire tant qu'il n'est pas rétabli. Vous pouvez faire appel dans les 20 jours.",
      es: 'El equipo de moderación de este servidor ocultó un espacio que gestionas. Sus miembros no podrán leerlo hasta que vuelva a mostrarse. Puedes apelar en los próximos 20 días.',
      pt: 'A moderação deste servidor ocultou um espaço que você administra. Os membros não poderão lê-lo até que ele volte a ser mostrado. Você pode recorrer em até 20 dias.',
      ja: 'このサーバーのモデレーターが、あなたの管理するスペースを非表示にしました。再表示されるまで、メンバーは読めません。20日以内に異議を申し立てられます。'
    }
  },
  'moderation.space.shown': {
    title: {
      en: 'A space of yours is visible again',
      fr: 'Un de vos espaces est de nouveau visible',
      es: 'Un espacio tuyo vuelve a ser visible',
      pt: 'Um espaço seu está visível de novo',
      ja: 'あなたのスペースが再び表示されています'
    },
    content: {
      en: "This server's moderators showed your space again.",
      fr: 'Les modérateurs de ce serveur ont de nouveau rendu votre espace visible.',
      es: 'El equipo de moderación de este servidor volvió a mostrar tu espacio.',
      pt: 'A moderação deste servidor voltou a mostrar seu espaço.',
      ja: 'このサーバーのモデレーターが、あなたのスペースを再表示しました。'
    }
  },
  'moderation.appeal.upheld': {
    title: {
      en: 'Your appeal was upheld',
      fr: 'Votre appel a été accepté',
      es: 'Se aceptó tu apelación',
      pt: 'Seu recurso foi aceito',
      ja: '異議が認められました'
    },
    content: {
      en: "The moderators lifted the strike. A removed post can't be restored, but it no longer counts against you.",
      fr: 'Les modérateurs ont levé la sanction. Une publication supprimée ne peut pas être rétablie, mais elle ne compte plus contre vous.',
      es: 'El equipo de moderación retiró la sanción. Una publicación eliminada no se puede recuperar, pero ya no cuenta en tu contra.',
      pt: 'A moderação retirou a advertência. Um post removido não pode ser restaurado, mas não conta mais contra você.',
      ja: 'モデレーターが違反の記録を取り消しました。削除された投稿は復元できませんが、今後あなたの不利にはなりません。'
    }
  },
  'moderation.appeal.upheld.space': {
    title: {
      en: 'Your appeal was upheld',
      fr: 'Votre appel a été accepté',
      es: 'Se aceptó tu apelación',
      pt: 'Seu recurso foi aceito',
      ja: '異議が認められました'
    },
    content: {
      en: 'The moderators lifted the strike, and your space is visible again.',
      fr: 'Les modérateurs ont levé la sanction, et votre espace est de nouveau visible.',
      es: 'El equipo de moderación retiró la sanción, y tu espacio vuelve a ser visible.',
      pt: 'A moderação retirou a advertência, e seu espaço está visível de novo.',
      ja: 'モデレーターが違反の記録を取り消し、あなたのスペースは再び表示されています。'
    }
  },
  'moderation.appeal.rejected': {
    title: {
      en: 'Your appeal was rejected',
      fr: 'Votre appel a été rejeté',
      es: 'Se rechazó tu apelación',
      pt: 'Seu recurso foi rejeitado',
      ja: '異議は却下されました'
    },
    content: {
      en: 'The moderators kept their decision.',
      fr: 'Les modérateurs ont maintenu leur décision.',
      es: 'El equipo de moderación mantuvo su decisión.',
      pt: 'A moderação manteve a decisão.',
      ja: 'モデレーターは決定を維持しました。'
    }
  }
} satisfies Record<string, MailTexts>;

export type StrikeText = keyof typeof STRIKE_TEXTS;

export const strikeTexts = (text: StrikeText): MailTexts => STRIKE_TEXTS[text];

/** The strike's mail. Takes the parameter `strikeReason`, what the moderator wrote, when there is one. */
export function strikeMail(text: StrikeText): MailTexts {
  const { title, content } = STRIKE_TEXTS[text];
  const reason: Translations = { en: 'Reason:', fr: 'Motif :', es: 'Motivo:', pt: 'Motivo:', ja: '理由:' };
  return {
    title,
    content: Object.fromEntries(
      Object.entries(content).map(([locale, body]) => [
        locale,
        `${body}{{#if strikeReason}}\n\n${reason[locale]} {{strikeReason}}{{/if}}`
      ])
    )
  };
}

export interface ModerationSummaryNumbers {
  period: { start: string; end: string };
  filters: { active: number; total: number; actions: { hide: number; warn: number; filter: number } };
  mutes: { total: number };
  blocks: { total: number };
}

/** To the provider's moderators: reports made here that nobody has been told of yet. */
export function reportsWaitingMail(
  count: number,
  urgent: boolean
): MailTexts & {
  actions: { caption: Translations; link: string }[];
} {
  const one = count === 1;
  return {
    title: {
      en: `${urgent ? 'Urgent: ' : ''}${one ? 'a new report is waiting' : `${count} new reports are waiting`}`,
      fr: `${urgent ? 'Urgent : ' : ''}${one ? 'un nouveau signalement attend' : `${count} nouveaux signalements attendent`}`,
      es: `${urgent ? 'Urgente: ' : ''}${one ? 'hay una denuncia nueva' : `hay ${count} denuncias nuevas`}`,
      pt: `${urgent ? 'Urgente: ' : ''}${one ? 'há uma nova denúncia' : `há ${count} novas denúncias`}`,
      ja: `${urgent ? '【至急】' : ''}新しい報告が${count}件あります`
    },
    content: {
      en: `${urgent ? 'At least one is about child safety, self-harm or violence. ' : ''}Open the moderation page to look at what was reported and decide.`,
      fr: `${urgent ? "Au moins un concerne la sécurité d'un enfant, l'automutilation ou la violence. " : ''}Ouvrez la page de modération pour voir ce qui a été signalé et décider.`,
      es: `${urgent ? 'Al menos una trata de la seguridad de menores, autolesiones o violencia. ' : ''}Abre la página de moderación para ver lo denunciado y decidir.`,
      pt: `${urgent ? 'Pelo menos uma trata de segurança infantil, automutilação ou violência. ' : ''}Abra a página de moderação para ver o que foi denunciado e decidir.`,
      ja: `${urgent ? '子どもの安全、自傷行為、または暴力に関する報告が含まれています。' : ''}モデレーションページを開いて内容を確認し、対応を決めてください。`
    },
    actions: [
      {
        caption: {
          en: 'Open reports',
          fr: 'Ouvrir les signalements',
          es: 'Abrir las denuncias',
          pt: 'Abrir as denúncias',
          ja: '報告を開く'
        },
        link: MODERATION_PAGE
      }
    ]
  };
}

/** Takes the parameter `mediaMode`: the owner's setting for sensitive media. */
export function moderationSummaryMail({ period, filters, mutes, blocks }: ModerationSummaryNumbers): MailTexts {
  const { hide, warn, filter } = filters.actions;
  return {
    title: {
      en: 'Your monthly moderation summary',
      fr: 'Votre résumé mensuel de modération',
      es: 'Tu resumen mensual de moderación',
      pt: 'Seu resumo mensal de moderação',
      ja: '月次モデレーションレポート'
    },
    content: {
      en: [
        `Period start: ${period.start}`,
        `Period end: ${period.end}`,
        '',
        `Keyword filters: ${filters.active} active (${filters.total} total)`,
        `Filter actions: hide=${hide}, warn=${warn}, filter=${filter}`,
        `Muted accounts: ${mutes.total}`,
        `Blocked accounts: ${blocks.total}`,
        'Sensitive media mode: {{mediaMode}}'
      ].join('\n'),
      fr: [
        `Début de la période : ${mailDate(period.start, 'fr')}`,
        `Fin de la période : ${mailDate(period.end, 'fr')}`,
        '',
        `Filtres par mots-clés actifs : ${filters.active} (${filters.total} au total)`,
        `Actions des filtres : masquer=${hide}, avertir=${warn}, filtrer=${filter}`,
        `Comptes masqués : ${mutes.total}`,
        `Comptes bloqués : ${blocks.total}`,
        'Affichage des médias sensibles : {{mediaMode}}'
      ].join('\n'),
      es: [
        `Inicio del periodo: ${mailDate(period.start, 'es')}`,
        `Fin del periodo: ${mailDate(period.end, 'es')}`,
        '',
        `Filtros por palabras activos: ${filters.active} (${filters.total} en total)`,
        `Acciones de los filtros: ocultar=${hide}, avisar=${warn}, filtrar=${filter}`,
        `Cuentas silenciadas: ${mutes.total}`,
        `Cuentas bloqueadas: ${blocks.total}`,
        'Contenido sensible: {{mediaMode}}'
      ].join('\n'),
      pt: [
        `Início do período: ${mailDate(period.start, 'pt')}`,
        `Fim do período: ${mailDate(period.end, 'pt')}`,
        '',
        `Filtros de palavras ativos: ${filters.active} (${filters.total} no total)`,
        `Ações dos filtros: ocultar=${hide}, avisar=${warn}, filtrar=${filter}`,
        `Contas silenciadas: ${mutes.total}`,
        `Contas bloqueadas: ${blocks.total}`,
        'Mídia sensível: {{mediaMode}}'
      ].join('\n'),
      ja: [
        `期間の開始: ${mailDate(period.start, 'ja')}`,
        `期間の終了: ${mailDate(period.end, 'ja')}`,
        '',
        `有効なキーワードフィルター: ${filters.active} （全${filters.total}件）`,
        `フィルターの動作: 非表示=${hide}, 警告=${warn}, 絞り込み=${filter}`,
        `ミュートしたアカウント: ${mutes.total}`,
        `ブロックしたアカウント: ${blocks.total}`,
        'センシティブなメディア: {{mediaMode}}'
      ].join('\n')
    }
  };
}

/** Tells an owner that their domain has stopped leading to their account, so other servers show the server's address. */
export function fediverseAddressLostMail(address: string, now: string): MailTexts {
  return {
    title: {
      en: 'Your fediverse address has changed back',
      fr: 'Votre adresse dans le fédivers est redevenue la précédente',
      es: 'Tu dirección del fediverso ha vuelto a ser la anterior',
      pt: 'Seu endereço no fediverso voltou a ser o anterior',
      ja: 'Fediverseのアドレスが元に戻りました'
    },
    content: {
      en: `The domain of @${address} has not led to your account for three days, so people now see @${now} again. Your followers and posts are all still there. To use your domain again, repair its redirect and choose it once more under Settings.`,
      fr: `Le domaine de @${address} ne mène plus à votre compte depuis trois jours : votre adresse est donc de nouveau @${now}. Vos abonné·es et vos publications sont toujours là. Pour réutiliser votre domaine, réparez sa redirection et choisissez-le à nouveau dans les paramètres.`,
      es: `El dominio de @${address} lleva tres días sin dirigir a tu cuenta, así que tu dirección vuelve a ser @${now}. Tus seguidores y publicaciones siguen ahí. Para volver a usar tu dominio, repara su redirección y elígelo de nuevo en los ajustes.`,
      pt: `O domínio de @${address} não leva à sua conta há três dias, então seu endereço voltou a ser @${now}. Seus seguidores e publicações continuam lá. Para usar seu domínio de novo, conserte o redirecionamento e escolha-o outra vez nas configurações.`,
      ja: `@${address}のドメインが3日間あなたのアカウントにつながらなかったため、アドレスは@${now}に戻りました。フォロワーと投稿はそのままです。もう一度ドメインを使うには、リダイレクトを直してから、設定で選び直してください。`
    }
  };
}

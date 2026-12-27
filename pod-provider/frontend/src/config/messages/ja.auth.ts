import type { englishMessages } from '@semapps/auth-provider';

/** @semapps/auth-provider's own texts in Japanese: it only ships English and French ones. */
const japaneseMessages: typeof englishMessages = {
  auth: {
    dialog: {
      container_permissions: 'コンテナの権限',
      resource_permissions: 'リソースの権限',
      login_required: 'サインインが必要です'
    },
    action: {
      submit: '送信',
      permissions: '権限',
      signup: 'アカウントを作成',
      reset_password: 'パスワードを再設定',
      set_new_password: '新しいパスワードを設定',
      logout: 'サインアウト',
      login: 'サインイン',
      view_my_profile: 'プロフィールを見る',
      edit_my_profile: 'プロフィールを編集',
      show_password: 'パスワードを表示',
      hide_password: 'パスワードを隠す'
    },
    right: {
      resource: {
        read: '読み取り',
        append: '追記',
        write: '変更',
        control: '管理'
      },
      container: {
        read: '一覧を見る',
        append: '追加',
        write: '追加',
        control: '管理'
      }
    },
    agent: {
      anonymous: '全員',
      authenticated: 'サインインしている人'
    },
    input: {
      agent_select: 'ユーザーを追加...',
      name: '名前',
      username: 'ユーザー名',
      email: 'メールアドレス',
      username_or_email: 'ユーザー名またはメールアドレス',
      current_password: '現在のパスワード',
      new_password: '新しいパスワード',
      confirm_new_password: '新しいパスワード（確認）',
      password_strength: 'パスワードの強度',
      password_suggestions: 'パスワードを強くするヒント',
      password_suggestion: {
        add_lowercase_letters_a_z: '小文字（a-z）を追加する',
        add_uppercase_letters_a_z: '大文字（A-Z）を追加する',
        add_numbers_0_9: '数字（0-9）を追加する',
        add_special_characters: '記号（!@#$...）を追加する',
        make_it_at_least_8_characters_long: '8文字以上にする',
        make_it_at_least_14_characters_long_for_maximum_strength: '最も強くするには14文字以上にする'
      },
      password_too_weak: 'パスワードが弱すぎます。長くするか、記号を追加してください。',
      password_mismatch: 'パスワードが一致しません。',
      required_field: '必須項目',
      required_field_description: 'この項目は必須です',
      password_description: '安全のため、入力した文字は表示されません'
    },
    helper: {
      login: 'アカウントにサインイン',
      signup: 'アカウントを作成',
      reset_password: 'メールアドレスを入力してください。パスワード再設定用のリンクをお送りします',
      set_new_password: 'メールアドレスと新しいパスワードを入力してください'
    },
    message: {
      resource_show_forbidden: 'このリソースを見る権限がありません',
      resource_edit_forbidden: 'このリソースを編集する権限がありません',
      resource_delete_forbidden: 'このリソースを削除する権限がありません',
      resource_control_forbidden: 'このリソースを管理する権限がありません',
      container_create_forbidden: 'リソースを作成する権限がありません',
      container_list_forbidden: 'これらのリソースの一覧を見る権限がありません',
      unable_to_fetch_user_data: 'アカウントのデータを取得できませんでした',
      no_token_returned: 'トークンが返されませんでした',
      no_associated_oidc_issuer: 'このWebIDに関連付けられたOIDC発行者がありません',
      invalid_token_returned: '無効なトークンが返されました',
      signup_error: 'アカウントを作成できませんでした',
      user_not_allowed_to_login: 'このアカウントではサインインできません',
      user_email_not_found: 'このメールアドレスのアカウントはありません',
      user_email_exist: 'このメールアドレスのアカウントはすでにあります',
      username_exist: 'このユーザー名のアカウントはすでにあります',
      username_invalid: 'ユーザー名が無効です。使えるのは小文字、数字、ピリオド、ハイフンだけです',
      new_user_created: 'アカウントを作成しました',
      user_connected: 'サインインしました',
      user_disconnected: 'サインアウトしました',
      bad_request: '無効なリクエストです（サーバーの応答: %{error}）',
      account_settings_updated: 'アカウントの設定を保存しました',
      login_to_continue: '続けるにはサインインしてください',
      choose_pod_provider:
        '下の一覧からPodプロバイダーを選んでください。アプリのデータはすべてあなたのPodに保存されます。',
      unreachable_auth_server: '認証サーバーに接続できません'
    },
    notification: {
      reset_password_submitted: 'パスワードの再設定方法をメールでお送りしました',
      reset_password_error: 'エラーが発生しました',
      password_changed: 'パスワードを変更しました',
      new_password_error: 'エラーが発生しました',
      invalid_password: 'パスワードが正しくありません',
      get_settings_error: 'エラーが発生しました',
      update_settings_error: 'エラーが発生しました'
    },
    required: {
      email: 'メールアドレスを入力してください',
      password: 'パスワードを入力してください',
      identifier: '固有の識別子を入力してください',
      newPassword: '新しいパスワードを入力してください',
      newPasswordAgain: '新しいパスワードをもう一度入力してください'
    }
  }
};

export default japaneseMessages;

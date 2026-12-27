import type { TranslationMessages } from 'react-admin';

/** react-admin's own texts in Japanese: it only ships English and French ones. */
const japaneseMessages: TranslationMessages = {
  ra: {
    action: {
      add_filter: 'フィルターを追加',
      add: '追加',
      back: '戻る',
      bulk_actions: '%{smart_count}件選択中 |||| %{smart_count}件選択中',
      cancel: 'キャンセル',
      clear_array_input: 'リストを空にする',
      clear_input_value: '値を消去',
      clone: '複製',
      confirm: '確認',
      create: '作成',
      create_item: '%{item}を作成',
      delete: '削除',
      edit: '編集',
      export: '書き出す',
      list: '一覧',
      refresh: '更新',
      remove_filter: 'このフィルターを外す',
      remove_all_filters: 'すべてのフィルターを外す',
      remove: '削除',
      save: '保存',
      search: '検索',
      select_all: 'すべて選択',
      select_row: 'この行を選択',
      show: '表示',
      sort: '並べ替え',
      undo: '元に戻す',
      unselect: '選択を解除',
      expand: '展開',
      close: '閉じる',
      open_menu: 'メニューを開く',
      close_menu: 'メニューを閉じる',
      update: '更新',
      move_up: '上へ移動',
      move_down: '下へ移動',
      open: '開く',
      toggle_theme: 'ライトとダークを切り替える',
      select_columns: '列',
      update_application: 'アプリを再読み込み'
    },
    boolean: {
      true: 'はい',
      false: 'いいえ',
      null: ' '
    },
    page: {
      create: '%{name}を作成',
      dashboard: 'ダッシュボード',
      edit: '%{name} %{recordRepresentation}',
      error: '問題が発生しました',
      list: '%{name}',
      loading: '読み込み中',
      not_found: '見つかりません',
      show: '%{name} %{recordRepresentation}',
      empty: '%{name}はまだありません。',
      invite: '追加しますか？'
    },
    input: {
      file: {
        upload_several: 'アップロードするファイルをドロップするか、クリックして選んでください。',
        upload_single: 'アップロードするファイルをドロップするか、クリックして選んでください。'
      },
      image: {
        upload_several: 'アップロードする画像をドロップするか、クリックして選んでください。',
        upload_single: 'アップロードする画像をドロップするか、クリックして選んでください。'
      },
      references: {
        all_missing: '関連するデータが見つかりません。',
        many_missing: '関連するデータの一部が利用できなくなっています。',
        single_missing: '関連するデータは利用できなくなっています。'
      },
      password: {
        toggle_visible: 'パスワードを隠す',
        toggle_hidden: 'パスワードを表示'
      }
    },
    message: {
      about: '詳細情報',
      are_you_sure: 'よろしいですか？',
      auth_error: '認証トークンの確認中にエラーが発生しました。',
      bulk_delete_content: '選択した%{smart_count}件を削除しますか？ |||| 選択した%{smart_count}件を削除しますか？',
      bulk_delete_title: '%{name}を%{smart_count}件削除 |||| %{name}を%{smart_count}件削除',
      bulk_update_content: '選択した%{smart_count}件を更新しますか？ |||| 選択した%{smart_count}件を更新しますか？',
      bulk_update_title: '%{name}を%{smart_count}件更新 |||| %{name}を%{smart_count}件更新',
      clear_array_input: 'リストをすべて空にしますか？',
      delete_content: 'この項目を削除しますか？',
      delete_title: '%{name} #%{id}を削除',
      details: '詳細',
      error: 'エラーが発生し、処理を完了できませんでした。',
      invalid_form: '入力内容に誤りがあります。エラーを確認してください',
      loading: 'しばらくお待ちください',
      no: 'いいえ',
      not_found: 'アドレスが間違っているか、リンクが正しくありません。',
      yes: 'はい',
      unsaved_changes: '保存されていない変更があります。破棄しますか？'
    },
    navigation: {
      no_results: '結果はありません',
      no_more_results: '%{page}ページはありません。前のページをお試しください。',
      page_out_of_boundaries: '%{page}ページはありません',
      page_out_from_end: '最後のページより先には進めません',
      page_out_from_begin: '最初のページより前には戻れません',
      page_range_info: '%{offsetBegin}-%{offsetEnd} / %{total}件',
      partial_page_range_info: '%{offsetBegin}-%{offsetEnd} / %{offsetEnd}件以上',
      current_page: '%{page}ページ',
      page: '%{page}ページへ移動',
      first: '最初のページへ移動',
      last: '最後のページへ移動',
      next: '次のページへ移動',
      previous: '前のページへ移動',
      page_rows_per_page: '1ページの行数:',
      skip_nav: 'コンテンツへ移動'
    },
    sort: {
      sort_by: '%{field}で並べ替え（%{order}）',
      ASC: '昇順',
      DESC: '降順'
    },
    auth: {
      auth_check_error: '続けるにはサインインしてください',
      user_menu: 'プロフィール',
      username: 'ユーザー名',
      password: 'パスワード',
      sign_in: 'サインイン',
      sign_in_error: 'サインインできませんでした。もう一度お試しください',
      logout: 'サインアウト'
    },
    notification: {
      updated: '%{smart_count}件を更新しました |||| %{smart_count}件を更新しました',
      created: '項目を作成しました',
      deleted: '%{smart_count}件を削除しました |||| %{smart_count}件を削除しました',
      bad_item: '正しくない項目です',
      item_doesnt_exist: '項目が存在しません',
      http_error: 'サーバーとの通信エラーです',
      data_provider_error: 'dataProviderのエラーです。詳しくはコンソールを確認してください。',
      i18n_error: 'この言語の翻訳を読み込めませんでした',
      canceled: '操作をキャンセルしました',
      logged_out: 'セッションが終了しました。もう一度サインインしてください。',
      not_authorized: 'このリソースにアクセスする権限がありません。',
      application_update_available: '新しいバージョンがあります。'
    },
    validation: {
      required: '必須です',
      minLength: '%{min}文字以上にしてください',
      maxLength: '%{max}文字以内にしてください',
      minValue: '%{min}以上にしてください',
      maxValue: '%{max}以下にしてください',
      number: '数値を入力してください',
      email: '有効なメールアドレスを入力してください',
      oneOf: '次のいずれかにしてください: %{options}',
      regex: '決まった形式（正規表現）にしてください: %{pattern}',
      unique: '重複しない値にしてください'
    },
    saved_queries: {
      label: '保存した検索',
      query_name: '検索の名前',
      new_label: '現在の検索を保存...',
      new_dialog_title: '現在の検索に名前を付けて保存',
      remove_label: '保存した検索を削除',
      remove_label_with_name: '検索「%{name}」を削除',
      remove_dialog_title: '保存した検索を削除しますか？',
      remove_message: 'この検索をリストから削除しますか？',
      help: '一覧を絞り込み、この検索を後で使えるように保存します'
    },
    configurable: {
      customize: 'カスタマイズ',
      configureMode: 'このページを設定',
      inspector: {
        title: 'インスペクター',
        content: '画面の要素にカーソルを合わせると設定できます',
        reset: '設定をリセット',
        hideAll: 'すべて隠す',
        showAll: 'すべて表示'
      },
      Datagrid: {
        title: '表',
        unlabeled: '名前のない列 %{column}'
      },
      SimpleForm: {
        title: 'フォーム',
        unlabeled: '名前のない項目 %{input}'
      },
      SimpleList: {
        title: 'リスト',
        primaryText: 'メインテキスト',
        secondaryText: 'サブテキスト',
        tertiaryText: '補足テキスト'
      }
    }
  }
};

export default japaneseMessages;

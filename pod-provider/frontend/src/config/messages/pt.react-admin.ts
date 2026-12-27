import type { TranslationMessages } from 'react-admin';

/** react-admin's own texts in Portuguese: it only ships English and French ones. */
const portugueseMessages: TranslationMessages = {
  ra: {
    action: {
      add_filter: 'Adicionar filtro',
      add: 'Adicionar',
      back: 'Voltar',
      bulk_actions: '1 item selecionado |||| %{smart_count} itens selecionados',
      cancel: 'Cancelar',
      clear_array_input: 'Esvaziar a lista',
      clear_input_value: 'Limpar o valor',
      clone: 'Duplicar',
      confirm: 'Confirmar',
      create: 'Criar',
      create_item: 'Criar %{item}',
      delete: 'Excluir',
      edit: 'Editar',
      export: 'Exportar',
      list: 'Lista',
      refresh: 'Atualizar',
      remove_filter: 'Remover este filtro',
      remove_all_filters: 'Remover todos os filtros',
      remove: 'Remover',
      save: 'Salvar',
      search: 'Buscar',
      select_all: 'Selecionar tudo',
      select_row: 'Selecionar esta linha',
      show: 'Ver',
      sort: 'Ordenar',
      undo: 'Desfazer',
      unselect: 'Desmarcar',
      expand: 'Expandir',
      close: 'Fechar',
      open_menu: 'Abrir o menu',
      close_menu: 'Fechar o menu',
      update: 'Atualizar',
      move_up: 'Mover para cima',
      move_down: 'Mover para baixo',
      open: 'Abrir',
      toggle_theme: 'Alternar entre modo claro e escuro',
      select_columns: 'Colunas',
      update_application: 'Recarregar o aplicativo'
    },
    boolean: {
      true: 'Sim',
      false: 'Não',
      null: ' '
    },
    page: {
      create: 'Criar %{name}',
      dashboard: 'Painel',
      edit: '%{name} %{recordRepresentation}',
      error: 'Algo deu errado',
      list: '%{name}',
      loading: 'Carregando',
      not_found: 'Não encontrado',
      show: '%{name} %{recordRepresentation}',
      empty: 'Ainda não há nada em %{name}.',
      invite: 'Quer adicionar algo?'
    },
    input: {
      file: {
        upload_several: 'Arraste os arquivos para cá ou clique para escolhê-los.',
        upload_single: 'Arraste o arquivo para cá ou clique para escolhê-lo.'
      },
      image: {
        upload_several: 'Arraste as imagens para cá ou clique para escolhê-las.',
        upload_single: 'Arraste a imagem para cá ou clique para escolhê-la.'
      },
      references: {
        all_missing: 'Os dados relacionados não foram encontrados.',
        many_missing: 'Pelo menos um dos dados relacionados não está mais disponível.',
        single_missing: 'O dado relacionado não está mais disponível.'
      },
      password: {
        toggle_visible: 'Ocultar a senha',
        toggle_hidden: 'Mostrar a senha'
      }
    },
    message: {
      about: 'Sobre',
      are_you_sure: 'Tem certeza?',
      auth_error: 'Ocorreu um erro ao validar o token de autenticação.',
      bulk_delete_content:
        'Quer mesmo excluir este item (%{name})? |||| Quer mesmo excluir estes %{smart_count} itens?',
      bulk_delete_title: 'Excluir %{name} |||| Excluir %{smart_count} %{name}',
      bulk_update_content:
        'Quer mesmo atualizar este item (%{name})? |||| Quer mesmo atualizar estes %{smart_count} itens?',
      bulk_update_title: 'Atualizar %{name} |||| Atualizar %{smart_count} %{name}',
      clear_array_input: 'Quer mesmo esvaziar toda a lista?',
      delete_content: 'Quer mesmo excluir este item?',
      delete_title: 'Excluir %{name} #%{id}',
      details: 'Detalhes',
      error: 'Ocorreu um erro e não foi possível concluir sua solicitação.',
      invalid_form: 'O formulário não é válido. Verifique os erros',
      loading: 'Aguarde um momento',
      no: 'Não',
      not_found: 'O endereço está errado ou o link que você seguiu não é correto.',
      yes: 'Sim',
      unsaved_changes: 'Algumas das suas alterações não foram salvas. Quer mesmo descartá-las?'
    },
    navigation: {
      no_results: 'Nenhum resultado',
      no_more_results: 'A página %{page} não existe. Tente a anterior.',
      page_out_of_boundaries: 'A página %{page} não existe',
      page_out_from_end: 'Não há páginas depois da última',
      page_out_from_begin: 'Não há páginas antes da primeira',
      page_range_info: '%{offsetBegin}-%{offsetEnd} de %{total}',
      partial_page_range_info: '%{offsetBegin}-%{offsetEnd} de mais de %{offsetEnd}',
      current_page: 'Página %{page}',
      page: 'Ir para a página %{page}',
      first: 'Ir para a primeira página',
      last: 'Ir para a última página',
      next: 'Ir para a próxima página',
      previous: 'Ir para a página anterior',
      page_rows_per_page: 'Linhas por página:',
      skip_nav: 'Ir para o conteúdo'
    },
    sort: {
      sort_by: 'Ordenar por %{field} (%{order})',
      ASC: 'crescente',
      DESC: 'decrescente'
    },
    auth: {
      auth_check_error: 'Entre para continuar',
      user_menu: 'Perfil',
      username: 'Nome de usuário',
      password: 'Senha',
      sign_in: 'Entrar',
      sign_in_error: 'Não foi possível entrar. Tente de novo',
      logout: 'Sair'
    },
    notification: {
      updated: 'Item atualizado |||| %{smart_count} itens atualizados',
      created: 'Item criado',
      deleted: 'Item excluído |||| %{smart_count} itens excluídos',
      bad_item: 'Item incorreto',
      item_doesnt_exist: 'O item não existe',
      http_error: 'Erro de comunicação com o servidor',
      data_provider_error: 'Erro do dataProvider. Os detalhes estão no console.',
      i18n_error: 'Não foi possível carregar as traduções desse idioma',
      canceled: 'Ação cancelada',
      logged_out: 'Sua sessão terminou. Entre de novo.',
      not_authorized: 'Você não tem permissão para acessar este recurso.',
      application_update_available: 'Há uma nova versão disponível.'
    },
    validation: {
      required: 'Obrigatório',
      minLength: 'Deve ter pelo menos %{min} caracteres',
      maxLength: 'Deve ter no máximo %{max} caracteres',
      minValue: 'Deve ser no mínimo %{min}',
      maxValue: 'Deve ser no máximo %{max}',
      number: 'Deve ser um número',
      email: 'Deve ser um e-mail válido',
      oneOf: 'Deve ser um destes: %{options}',
      regex: 'Deve seguir um formato específico (expressão regular): %{pattern}',
      unique: 'Deve ser único'
    },
    saved_queries: {
      label: 'Buscas salvas',
      query_name: 'Nome da busca',
      new_label: 'Salvar a busca atual...',
      new_dialog_title: 'Salvar a busca atual como',
      remove_label: 'Excluir a busca salva',
      remove_label_with_name: 'Excluir a busca "%{name}"',
      remove_dialog_title: 'Excluir a busca salva?',
      remove_message: 'Quer mesmo excluir essa busca da sua lista?',
      help: 'Filtre a lista e salve esta busca para depois'
    },
    configurable: {
      customize: 'Personalizar',
      configureMode: 'Configurar esta página',
      inspector: {
        title: 'Inspetor',
        content: 'Passe o cursor pelos elementos da interface para configurá-los',
        reset: 'Restaurar as configurações',
        hideAll: 'Ocultar tudo',
        showAll: 'Mostrar tudo'
      },
      Datagrid: {
        title: 'Tabela',
        unlabeled: 'Coluna sem nome nº %{column}'
      },
      SimpleForm: {
        title: 'Formulário',
        unlabeled: 'Campo sem nome nº %{input}'
      },
      SimpleList: {
        title: 'Lista',
        primaryText: 'Texto principal',
        secondaryText: 'Texto secundário',
        tertiaryText: 'Texto terciário'
      }
    }
  }
};

export default portugueseMessages;

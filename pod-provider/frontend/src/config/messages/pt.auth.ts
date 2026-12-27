import type { englishMessages } from '@semapps/auth-provider';

/** @semapps/auth-provider's own texts in Portuguese: it only ships English and French ones. */
const portugueseMessages: typeof englishMessages = {
  auth: {
    dialog: {
      container_permissions: 'Permissões do contêiner',
      resource_permissions: 'Permissões do recurso',
      login_required: 'É preciso entrar'
    },
    action: {
      submit: 'Enviar',
      permissions: 'Permissões',
      signup: 'Criar conta',
      reset_password: 'Redefinir a senha',
      set_new_password: 'Definir a nova senha',
      logout: 'Sair',
      login: 'Entrar',
      view_my_profile: 'Ver meu perfil',
      edit_my_profile: 'Editar meu perfil',
      show_password: 'Mostrar a senha',
      hide_password: 'Ocultar a senha'
    },
    right: {
      resource: {
        read: 'Ler',
        append: 'Acrescentar',
        write: 'Modificar',
        control: 'Administrar'
      },
      container: {
        read: 'Ver a lista',
        append: 'Adicionar',
        write: 'Adicionar',
        control: 'Administrar'
      }
    },
    agent: {
      anonymous: 'Todo mundo',
      authenticated: 'Pessoas com a sessão iniciada'
    },
    input: {
      agent_select: 'Adicionar alguém...',
      name: 'Nome',
      username: 'Nome de usuário',
      email: 'E-mail',
      username_or_email: 'Nome de usuário ou e-mail',
      current_password: 'Senha atual',
      new_password: 'Nova senha',
      confirm_new_password: 'Repita a nova senha',
      password_strength: 'Força da senha',
      password_suggestions: 'Ideias para melhorar sua senha',
      password_suggestion: {
        add_lowercase_letters_a_z: 'Adicione letras minúsculas (a-z)',
        add_uppercase_letters_a_z: 'Adicione letras maiúsculas (A-Z)',
        add_numbers_0_9: 'Adicione números (0-9)',
        add_special_characters: 'Adicione caracteres especiais (!@#$...)',
        make_it_at_least_8_characters_long: 'Use pelo menos 8 caracteres',
        make_it_at_least_14_characters_long_for_maximum_strength: 'Use pelo menos 14 caracteres para a máxima segurança'
      },
      password_too_weak: 'A senha é fraca demais. Aumente o tamanho ou adicione caracteres especiais.',
      password_mismatch: 'As senhas não coincidem.',
      required_field: 'Campo obrigatório',
      required_field_description: 'Este campo é obrigatório',
      password_description: 'Por segurança, os caracteres digitados não aparecem'
    },
    helper: {
      login: 'Entre na sua conta',
      signup: 'Crie sua conta',
      reset_password: 'Digite seu e-mail abaixo e enviaremos um link para redefinir sua senha',
      set_new_password: 'Digite seu e-mail e uma nova senha'
    },
    message: {
      resource_show_forbidden: 'Você não tem permissão para ver este recurso',
      resource_edit_forbidden: 'Você não tem permissão para editar este recurso',
      resource_delete_forbidden: 'Você não tem permissão para excluir este recurso',
      resource_control_forbidden: 'Você não tem permissão para administrar este recurso',
      container_create_forbidden: 'Você não tem permissão para criar recursos',
      container_list_forbidden: 'Você não tem permissão para ver a lista destes recursos',
      unable_to_fetch_user_data: 'Não foi possível obter os dados da conta',
      no_token_returned: 'Nenhum token recebido',
      no_associated_oidc_issuer: 'Esse WebID não tem nenhum emissor OIDC associado',
      invalid_token_returned: 'O token recebido não é válido',
      signup_error: 'Não foi possível criar a conta',
      user_not_allowed_to_login: 'Você não pode entrar com esta conta',
      user_email_not_found: 'Nenhuma conta usa esse e-mail',
      user_email_exist: 'Já existe uma conta com esse e-mail',
      username_exist: 'Já existe uma conta com esse nome de usuário',
      username_invalid: 'O nome de usuário não é válido. Só são permitidos letras minúsculas, números, pontos e hifens',
      new_user_created: 'Sua conta foi criada',
      user_connected: 'Você entrou',
      user_disconnected: 'Você saiu',
      bad_request: 'Solicitação inválida (o servidor respondeu: %{error})',
      account_settings_updated: 'As configurações da sua conta foram salvas',
      login_to_continue: 'Entre para continuar',
      choose_pod_provider:
        'Escolha um provedor de Pods na lista abaixo. Todos os dados do aplicativo serão guardados no seu Pod.',
      unreachable_auth_server: 'Não foi possível acessar o servidor de autenticação'
    },
    notification: {
      reset_password_submitted: 'Enviamos um e-mail com instruções para redefinir a senha',
      reset_password_error: 'Ocorreu um erro',
      password_changed: 'Senha alterada',
      new_password_error: 'Ocorreu um erro',
      invalid_password: 'Senha inválida',
      get_settings_error: 'Ocorreu um erro',
      update_settings_error: 'Ocorreu um erro'
    },
    required: {
      email: 'Digite seu e-mail',
      password: 'Digite sua senha',
      identifier: 'Digite um identificador único',
      newPassword: 'Digite uma nova senha',
      newPasswordAgain: 'Digite a nova senha outra vez'
    }
  }
};

export default portugueseMessages;

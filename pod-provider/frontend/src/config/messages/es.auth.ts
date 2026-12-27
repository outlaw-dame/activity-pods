import type { englishMessages } from '@semapps/auth-provider';

/** @semapps/auth-provider's own texts in Spanish: it only ships English and French ones. */
const spanishMessages: typeof englishMessages = {
  auth: {
    dialog: {
      container_permissions: 'Permisos del contenedor',
      resource_permissions: 'Permisos del recurso',
      login_required: 'Hay que iniciar sesión'
    },
    action: {
      submit: 'Enviar',
      permissions: 'Permisos',
      signup: 'Crear cuenta',
      reset_password: 'Restablecer la contraseña',
      set_new_password: 'Guardar la nueva contraseña',
      logout: 'Cerrar sesión',
      login: 'Iniciar sesión',
      view_my_profile: 'Ver mi perfil',
      edit_my_profile: 'Editar mi perfil',
      show_password: 'Mostrar la contraseña',
      hide_password: 'Ocultar la contraseña'
    },
    right: {
      resource: {
        read: 'Leer',
        append: 'Ampliar',
        write: 'Modificar',
        control: 'Administrar'
      },
      container: {
        read: 'Ver la lista',
        append: 'Añadir',
        write: 'Añadir',
        control: 'Administrar'
      }
    },
    agent: {
      anonymous: 'Todo el mundo',
      authenticated: 'Personas con la sesión iniciada'
    },
    input: {
      agent_select: 'Añadir a alguien...',
      name: 'Nombre',
      username: 'Nombre de usuario',
      email: 'Correo electrónico',
      username_or_email: 'Nombre de usuario o correo electrónico',
      current_password: 'Contraseña actual',
      new_password: 'Nueva contraseña',
      confirm_new_password: 'Repite la nueva contraseña',
      password_strength: 'Seguridad de la contraseña',
      password_suggestions: 'Ideas para mejorar tu contraseña',
      password_suggestion: {
        add_lowercase_letters_a_z: 'Añade letras minúsculas (a-z)',
        add_uppercase_letters_a_z: 'Añade letras mayúsculas (A-Z)',
        add_numbers_0_9: 'Añade números (0-9)',
        add_special_characters: 'Añade caracteres especiales (!@#$...)',
        make_it_at_least_8_characters_long: 'Usa al menos 8 caracteres',
        make_it_at_least_14_characters_long_for_maximum_strength: 'Usa al menos 14 caracteres para la máxima seguridad'
      },
      password_too_weak: 'La contraseña es demasiado débil. Hazla más larga o añade caracteres especiales.',
      password_mismatch: 'Las contraseñas no coinciden.',
      required_field: 'Campo obligatorio',
      required_field_description: 'Este campo es obligatorio',
      password_description: 'Por seguridad, los caracteres que escribas no se verán'
    },
    helper: {
      login: 'Inicia sesión en tu cuenta',
      signup: 'Crea tu cuenta',
      reset_password: 'Escribe tu correo aquí abajo y te enviaremos un enlace para restablecer tu contraseña',
      set_new_password: 'Escribe tu correo y una nueva contraseña'
    },
    message: {
      resource_show_forbidden: 'No tienes permiso para ver este recurso',
      resource_edit_forbidden: 'No tienes permiso para editar este recurso',
      resource_delete_forbidden: 'No tienes permiso para eliminar este recurso',
      resource_control_forbidden: 'No tienes permiso para administrar este recurso',
      container_create_forbidden: 'No tienes permiso para crear recursos',
      container_list_forbidden: 'No tienes permiso para ver la lista de estos recursos',
      unable_to_fetch_user_data: 'No se pudieron obtener los datos de la cuenta',
      no_token_returned: 'No se recibió ningún token',
      no_associated_oidc_issuer: 'Ese WebID no tiene ningún emisor OIDC asociado',
      invalid_token_returned: 'El token recibido no es válido',
      signup_error: 'No se pudo crear la cuenta',
      user_not_allowed_to_login: 'No puedes iniciar sesión con esta cuenta',
      user_email_not_found: 'No hay ninguna cuenta con ese correo electrónico',
      user_email_exist: 'Ya hay una cuenta con ese correo electrónico',
      username_exist: 'Ya hay una cuenta con ese nombre de usuario',
      username_invalid:
        'El nombre de usuario no es válido. Solo se permiten letras minúsculas, números, puntos y guiones',
      new_user_created: 'Tu cuenta se creó correctamente',
      user_connected: 'Has iniciado sesión',
      user_disconnected: 'Has cerrado la sesión',
      bad_request: 'Solicitud incorrecta (el servidor respondió: %{error})',
      account_settings_updated: 'Se guardaron los ajustes de tu cuenta',
      login_to_continue: 'Inicia sesión para continuar',
      choose_pod_provider:
        'Elige un proveedor de Pods en la lista de abajo. Todos los datos de la aplicación se guardarán en tu Pod.',
      unreachable_auth_server: 'No se puede conectar con el servidor de autenticación'
    },
    notification: {
      reset_password_submitted: 'Te enviamos un correo con las instrucciones para restablecer la contraseña',
      reset_password_error: 'Hubo un error',
      password_changed: 'Contraseña cambiada',
      new_password_error: 'Hubo un error',
      invalid_password: 'Contraseña incorrecta',
      get_settings_error: 'Hubo un error',
      update_settings_error: 'Hubo un error'
    },
    required: {
      email: 'Escribe tu correo electrónico',
      password: 'Escribe tu contraseña',
      identifier: 'Escribe un identificador único',
      newPassword: 'Escribe una nueva contraseña',
      newPasswordAgain: 'Escribe otra vez la nueva contraseña'
    }
  }
};

export default spanishMessages;

import type { TranslationMessages } from 'react-admin';

/** react-admin's own texts in Spanish: it only ships English and French ones. */
const spanishMessages: TranslationMessages = {
  ra: {
    action: {
      add_filter: 'Añadir filtro',
      add: 'Añadir',
      back: 'Volver',
      bulk_actions: '1 elemento seleccionado |||| %{smart_count} elementos seleccionados',
      cancel: 'Cancelar',
      clear_array_input: 'Vaciar la lista',
      clear_input_value: 'Borrar el valor',
      clone: 'Duplicar',
      confirm: 'Confirmar',
      create: 'Crear',
      create_item: 'Crear %{item}',
      delete: 'Eliminar',
      edit: 'Editar',
      export: 'Exportar',
      list: 'Lista',
      refresh: 'Actualizar',
      remove_filter: 'Quitar este filtro',
      remove_all_filters: 'Quitar todos los filtros',
      remove: 'Quitar',
      save: 'Guardar',
      search: 'Buscar',
      select_all: 'Seleccionar todo',
      select_row: 'Seleccionar esta fila',
      show: 'Ver',
      sort: 'Ordenar',
      undo: 'Deshacer',
      unselect: 'Quitar la selección',
      expand: 'Desplegar',
      close: 'Cerrar',
      open_menu: 'Abrir el menú',
      close_menu: 'Cerrar el menú',
      update: 'Actualizar',
      move_up: 'Subir',
      move_down: 'Bajar',
      open: 'Abrir',
      toggle_theme: 'Cambiar entre modo claro y oscuro',
      select_columns: 'Columnas',
      update_application: 'Volver a cargar la aplicación'
    },
    boolean: {
      true: 'Sí',
      false: 'No',
      null: ' '
    },
    page: {
      create: 'Crear %{name}',
      dashboard: 'Panel',
      edit: '%{name} %{recordRepresentation}',
      error: 'Algo salió mal',
      list: '%{name}',
      loading: 'Cargando',
      not_found: 'No encontrado',
      show: '%{name} %{recordRepresentation}',
      empty: 'Todavía no hay nada en %{name}.',
      invite: '¿Quieres añadir algo?'
    },
    input: {
      file: {
        upload_several: 'Arrastra aquí los archivos que quieras subir, o pulsa para elegirlos.',
        upload_single: 'Arrastra aquí el archivo que quieras subir, o pulsa para elegirlo.'
      },
      image: {
        upload_several: 'Arrastra aquí las imágenes que quieras subir, o pulsa para elegirlas.',
        upload_single: 'Arrastra aquí la imagen que quieras subir, o pulsa para elegirla.'
      },
      references: {
        all_missing: 'No se encontraron los datos relacionados.',
        many_missing: 'Al menos uno de los datos relacionados ya no está disponible.',
        single_missing: 'El dato relacionado ya no está disponible.'
      },
      password: {
        toggle_visible: 'Ocultar la contraseña',
        toggle_hidden: 'Mostrar la contraseña'
      }
    },
    message: {
      about: 'Acerca de',
      are_you_sure: '¿Seguro?',
      auth_error: 'Hubo un error al validar el token de autenticación.',
      bulk_delete_content:
        '¿Seguro que quieres eliminar este elemento (%{name})? |||| ¿Seguro que quieres eliminar estos %{smart_count} elementos?',
      bulk_delete_title: 'Eliminar %{name} |||| Eliminar %{smart_count} %{name}',
      bulk_update_content:
        '¿Seguro que quieres actualizar este elemento (%{name})? |||| ¿Seguro que quieres actualizar estos %{smart_count} elementos?',
      bulk_update_title: 'Actualizar %{name} |||| Actualizar %{smart_count} %{name}',
      clear_array_input: '¿Seguro que quieres vaciar toda la lista?',
      delete_content: '¿Seguro que quieres eliminar este elemento?',
      delete_title: 'Eliminar %{name} #%{id}',
      details: 'Detalles',
      error: 'Hubo un error y no se pudo completar tu solicitud.',
      invalid_form: 'El formulario no es válido. Revisa los errores',
      loading: 'Espera un momento',
      no: 'No',
      not_found: 'La dirección está mal escrita o el enlace que seguiste no es correcto.',
      yes: 'Sí',
      unsaved_changes: 'Algunos de tus cambios no se guardaron. ¿Seguro que quieres descartarlos?'
    },
    navigation: {
      no_results: 'No hay resultados',
      no_more_results: 'La página %{page} no existe. Prueba con la anterior.',
      page_out_of_boundaries: 'La página %{page} no existe',
      page_out_from_end: 'No hay más páginas después de la última',
      page_out_from_begin: 'No hay páginas antes de la primera',
      page_range_info: '%{offsetBegin}-%{offsetEnd} de %{total}',
      partial_page_range_info: '%{offsetBegin}-%{offsetEnd} de más de %{offsetEnd}',
      current_page: 'Página %{page}',
      page: 'Ir a la página %{page}',
      first: 'Ir a la primera página',
      last: 'Ir a la última página',
      next: 'Ir a la página siguiente',
      previous: 'Ir a la página anterior',
      page_rows_per_page: 'Filas por página:',
      skip_nav: 'Ir al contenido'
    },
    sort: {
      sort_by: 'Ordenar por %{field} (%{order})',
      ASC: 'ascendente',
      DESC: 'descendente'
    },
    auth: {
      auth_check_error: 'Inicia sesión para continuar',
      user_menu: 'Perfil',
      username: 'Nombre de usuario',
      password: 'Contraseña',
      sign_in: 'Iniciar sesión',
      sign_in_error: 'No se pudo iniciar sesión. Inténtalo de nuevo',
      logout: 'Cerrar sesión'
    },
    notification: {
      updated: 'Elemento actualizado |||| %{smart_count} elementos actualizados',
      created: 'Elemento creado',
      deleted: 'Elemento eliminado |||| %{smart_count} elementos eliminados',
      bad_item: 'Elemento incorrecto',
      item_doesnt_exist: 'El elemento no existe',
      http_error: 'Error de comunicación con el servidor',
      data_provider_error: 'Error del dataProvider. Los detalles están en la consola.',
      i18n_error: 'No se pudieron cargar las traducciones de ese idioma',
      canceled: 'Acción cancelada',
      logged_out: 'Tu sesión terminó. Vuelve a iniciar sesión.',
      not_authorized: 'No tienes permiso para acceder a este recurso.',
      application_update_available: 'Hay una nueva versión disponible.'
    },
    validation: {
      required: 'Obligatorio',
      minLength: 'Debe tener al menos %{min} caracteres',
      maxLength: 'Debe tener como máximo %{max} caracteres',
      minValue: 'Debe ser como mínimo %{min}',
      maxValue: 'Debe ser como máximo %{max}',
      number: 'Debe ser un número',
      email: 'Debe ser un correo electrónico válido',
      oneOf: 'Debe ser uno de estos: %{options}',
      regex: 'Debe seguir un formato concreto (expresión regular): %{pattern}',
      unique: 'Debe ser único'
    },
    saved_queries: {
      label: 'Búsquedas guardadas',
      query_name: 'Nombre de la búsqueda',
      new_label: 'Guardar la búsqueda actual...',
      new_dialog_title: 'Guardar la búsqueda actual como',
      remove_label: 'Eliminar la búsqueda guardada',
      remove_label_with_name: 'Eliminar la búsqueda "%{name}"',
      remove_dialog_title: '¿Eliminar la búsqueda guardada?',
      remove_message: '¿Seguro que quieres eliminar esa búsqueda de tu lista?',
      help: 'Filtra la lista y guarda esta búsqueda para más tarde'
    },
    configurable: {
      customize: 'Personalizar',
      configureMode: 'Configurar esta página',
      inspector: {
        title: 'Inspector',
        content: 'Pasa el cursor por los elementos de la interfaz para configurarlos',
        reset: 'Restablecer los ajustes',
        hideAll: 'Ocultar todo',
        showAll: 'Mostrar todo'
      },
      Datagrid: {
        title: 'Tabla',
        unlabeled: 'Columna sin nombre n.º %{column}'
      },
      SimpleForm: {
        title: 'Formulario',
        unlabeled: 'Campo sin nombre n.º %{input}'
      },
      SimpleList: {
        title: 'Lista',
        primaryText: 'Texto principal',
        secondaryText: 'Texto secundario',
        tertiaryText: 'Texto terciario'
      }
    }
  }
};

export default spanishMessages;

import ProfileShow from './ProfileShow';

export default {
  config: {
    show: ProfileShow,
    options: {
      label: 'Profiles'
    },
    recordRepresentation: 'vcard:given-name'
  },
  dataModel: {
    types: ['vcard:Individual', 'as:Profile']
  },
  translations: {
    en: {
      name: 'Profile |||| Profiles',
      fields: {
        'vcard:given-name': 'Name',
        'vcard:family-name': 'Family name',
        'vcard:note': 'About you',
        'vcard:photo': 'Picture',
        'vcard:hasAddress': 'Home address'
      }
    },
    fr: {
      name: 'Profil |||| Profils',
      fields: {
        'vcard:given-name': 'Prénom',
        'vcard:family-name': 'Nom de famille',
        'vcard:note': 'En deux mots',
        'vcard:photo': 'Photo',
        'vcard:hasAddress': 'Adresse du domicile'
      }
    },
    es: {
      name: 'Perfil |||| Perfiles',
      fields: {
        'vcard:given-name': 'Nombre',
        'vcard:family-name': 'Apellidos',
        'vcard:note': 'Sobre ti',
        'vcard:photo': 'Foto',
        'vcard:hasAddress': 'Domicilio'
      }
    },
    pt: {
      name: 'Perfil |||| Perfis',
      fields: {
        'vcard:given-name': 'Nome',
        'vcard:family-name': 'Sobrenome',
        'vcard:note': 'Sobre você',
        'vcard:photo': 'Foto',
        'vcard:hasAddress': 'Endereço residencial'
      }
    },
    ja: {
      name: 'プロフィール |||| プロフィール',
      fields: {
        'vcard:given-name': '名',
        'vcard:family-name': '姓',
        'vcard:note': '自己紹介',
        'vcard:photo': '写真',
        'vcard:hasAddress': '自宅の住所'
      }
    }
  }
};

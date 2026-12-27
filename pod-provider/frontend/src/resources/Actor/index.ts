import ActorShow from './ActorShow';
import type { RaRecord } from 'react-admin';

export default {
  config: {
    show: ActorShow,
    recordRepresentation: (record: RaRecord) => record.name || record.preferredUsername
  },
  dataModel: {
    types: ['as:Person', 'foaf:Person']
  },
  translations: {
    en: {
      name: 'User |||| Users',
      fields: {
        id: 'User ID',
        preferredUsername: 'User ID',
        name: 'Name',
        summary: 'About you',
        icon: 'Avatar',
        'dc:created': 'Account created'
      }
    },
    fr: {
      name: 'Utilisateur |||| Utilisateurs',
      fields: {
        id: 'Identifiant',
        preferredUsername: 'Identifiant',
        name: 'Nom',
        summary: 'En deux mots',
        icon: 'Avatar',
        'dc:created': "Date d'inscription"
      }
    },
    es: {
      name: 'Persona |||| Personas',
      fields: {
        id: 'Nombre de usuario',
        preferredUsername: 'Nombre de usuario',
        name: 'Nombre',
        summary: 'Sobre ti',
        icon: 'Avatar',
        'dc:created': 'Fecha de registro'
      }
    },
    pt: {
      name: 'Pessoa |||| Pessoas',
      fields: {
        id: 'Nome de usuário',
        preferredUsername: 'Nome de usuário',
        name: 'Nome',
        summary: 'Sobre você',
        icon: 'Avatar',
        'dc:created': 'Data de cadastro'
      }
    },
    ja: {
      name: 'ユーザー |||| ユーザー',
      fields: {
        id: 'ユーザーID',
        preferredUsername: 'ユーザーID',
        name: '名前',
        summary: '自己紹介',
        icon: 'アバター',
        'dc:created': 'アカウント作成日'
      }
    }
  }
};

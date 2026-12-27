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
    }
  }
};

import LocationCreate from './LocationCreate';
import LocationEdit from './LocationEdit';
import LocationList from './LocationList';
import PlaceIcon from '@mui/icons-material/Place';

export default {
  config: {
    create: LocationCreate,
    edit: LocationEdit,
    list: LocationList,
    icon: PlaceIcon,
    options: {
      label: 'Adresses'
    },
    recordRepresentation: 'vcard:given-name'
  },
  dataModel: {
    types: ['vcard:Location'],
    list: {
      blankNodes: ['vcard:hasAddress/vcard:hasGeo']
    }
  },
  translations: {
    en: {
      name: 'Address |||| Addresses',
      fields: {
        'vcard:given-name': 'Name',
        'vcard:hasAddress': 'Address',
        'vcard:note': 'Comment'
      }
    },
    fr: {
      name: 'Adresse |||| Adresses',
      fields: {
        'vcard:given-name': 'Nom du lieu',
        'vcard:hasAddress': 'Adresse',
        'vcard:note': 'Indications'
      }
    },
    es: {
      name: 'Dirección |||| Direcciones',
      fields: {
        'vcard:given-name': 'Nombre del lugar',
        'vcard:hasAddress': 'Dirección',
        'vcard:note': 'Indicaciones'
      }
    },
    pt: {
      name: 'Endereço |||| Endereços',
      fields: {
        'vcard:given-name': 'Nome do lugar',
        'vcard:hasAddress': 'Endereço',
        'vcard:note': 'Observações'
      }
    },
    ja: {
      name: '住所 |||| 住所',
      fields: {
        'vcard:given-name': '場所の名前',
        'vcard:hasAddress': '住所',
        'vcard:note': 'コメント'
      }
    }
  }
};

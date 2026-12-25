import moleculer from 'moleculer';

const BaseSerializer = moleculer.Serializers.Base;

/**
 * Custom serializer which correctly handle RDF.js data model objects
 * Needed to be able to call the ldp.resource.patch action from the tests
 *
 * TODO Consider using the Avro serializer, which handles custom types
 * https://moleculer.services/docs/0.14/networking#Avro-serializer
 * https://github.com/mtth/avsc/wiki/Advanced-usage#logical-types
 *  */
export class RdfJSONSerializer extends BaseSerializer {
  override serialize(obj: object): Buffer {
    return Buffer.from(
      JSON.stringify(obj, (_, value: unknown) => {
        if (value && typeof value === 'object') {
          const proto = Object.getPrototypeOf(value) as { termType?: unknown } | null;
          if (proto?.termType) {
            return {
              termType: proto.termType,
              ...value
            };
          }
        }
        return value;
      })
    );
  }

  override deserialize(buf: Buffer): Record<string, unknown> {
    // JSON.parse reads the Buffer as its string, as it always has.
    return JSON.parse(buf as unknown as string) as Record<string, unknown>;
  }
}

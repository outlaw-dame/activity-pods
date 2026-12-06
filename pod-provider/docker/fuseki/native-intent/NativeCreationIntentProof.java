package org.activitypods.paper.storage;

import java.nio.file.Path;
import java.util.Base64;

/** Disposable process harness, not included in any runtime image. */
public final class NativeCreationIntentProof {
    public static void main(String[] args) {
        try {
            if (args.length != 16 && args.length != 11) throw new IllegalArgumentException();
            var decoder = Base64.getDecoder();
            var journal = new NativeCreationIntent(Path.of(args[0]), args[1], args[2], args[3],
                decoder.decode(args[4]), args[5], decoder.decode(args[6]), args[7]);
            NativeCreationIntent.Intent intent;
            if (args.length == 11) {
                intent = journal.admitCanonical(args[8], args[9], decoder.decode(args[10]));
            } else {
                var claim = new NativeCreationIntent.Claim(args[8], args[9], args[10], args[11],
                    Long.parseLong(args[12]), Long.parseLong(args[13]), args[14]);
                intent = journal.admit(claim, decoder.decode(args[15]));
            }
            System.out.println(intent.ticketSha256() + " " + intent.assemblerSha256());
            // Abrupt termination after durable admission, no shutdown hooks.
            Runtime.getRuntime().halt(0);
        } catch (Exception ex) {
            System.err.println("Intent refused");
            Runtime.getRuntime().halt(64);
        }
    }
}

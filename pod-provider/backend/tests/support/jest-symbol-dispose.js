'use strict';

// Node defines Symbol.dispose and Symbol.asyncDispose in its main context, but Jest runs each test file in a vm
// context of its own, where they are missing. @atproto/car (used by the ATProto repository service) releases its CAR
// readers with `await using`, compiled to code that needs them. Define them here for that context only; production
// code runs in Node's main context and never loads this file.
if (typeof Symbol.dispose !== 'symbol') {
  Object.defineProperty(Symbol, 'dispose', { value: Symbol.for('nodejs.dispose') });
}
if (typeof Symbol.asyncDispose !== 'symbol') {
  Object.defineProperty(Symbol, 'asyncDispose', { value: Symbol.for('nodejs.asyncDispose') });
}

// secret-js-03
// ruleid: hardcoded-secret-literal-assignment-javascript
const stripeSecret: string = "not a real stripe secret only for a unit test";

export function stripeClient(): Stripe {
  return new Stripe(stripeSecret);
}

// ok: hardcoded-secret-literal-assignment-javascript
const stripeSecret = process.env.STRIPE_SECRET_KEY as string;

export function stripeClient(): Stripe {
  return new Stripe(stripeSecret);
}

// secret-js-04
// ruleid: hardcoded-secret-literal-assignment-javascript
const jwtSigningKey: string = "not a real jwt key only for a unit test";

export function sign(payload: object): string {
  return jwt.sign(payload, jwtSigningKey);
}

// ok: hardcoded-secret-literal-assignment-javascript
const jwtSigningKey = process.env.JWT_SIGNING_KEY as string;

export function sign(payload: object): string {
  return jwt.sign(payload, jwtSigningKey);
}

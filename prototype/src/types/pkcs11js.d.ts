// `pkcs11js` is an OPTIONAL native dependency, loaded only on the production
// hardware path (Pkcs11Token) and never in this repo's demo/CI. This ambient
// declaration lets the codebase typecheck whether or not it is installed.
declare module "pkcs11js";

import { createHash } from "node:crypto";
import jwt from "jsonwebtoken";

export function sessionToken(user: string, privateKey: string): string {
  return jwt.sign({ sub: user }, privateKey, { algorithm: "RS256" });
}

export function etag(body: string): string {
  return createHash("sha1").update(body).digest("hex");
}

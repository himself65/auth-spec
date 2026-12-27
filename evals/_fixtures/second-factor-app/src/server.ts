import express from "express";
import { apiKeys } from "./api-keys.js";
import { magicLink } from "./magic-link.js";
import { passkey } from "./passkey.js";
import { password } from "./password.js";
import { phone } from "./phone.js";
import { twoFactor } from "./two-factor.js";

const app = express();
app.use(express.json());
app.use(password);
app.use(magicLink);
app.use(phone);
app.use(twoFactor);
app.use(passkey);
app.use(apiKeys);

app.listen(Number(process.env.PORT ?? 3000));

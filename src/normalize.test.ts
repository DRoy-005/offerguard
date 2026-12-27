import { test } from "node:test";
import assert from "node:assert/strict";
import { normalize } from "./normalize";
import { check } from "./check";

test("undoes common disguises", () => {
  assert.equal(normalize("Send O T P and f.e.e"), "Send OTP and fee");
  assert.equal(normalize("share 0TP for j0b"), "share OTP for job");
});
test("leaves amounts, dates and links alone", () => {
  const text = "Pay 1000 on 10.01.2027 at https://a.b.c.example.com/j0b";
  assert.equal(normalize(text), text);
});
test("disguised OTP request scores like the plain one", () => {
  assert.equal(check("Send your O.T.P now").score, check("Send your OTP now").score);
});
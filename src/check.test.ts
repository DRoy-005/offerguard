import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { check, nextSteps } from "./check";

describe("check", () => {
  it("flags a payment scam as High risk, caps score at 100, and returns urgent next steps", () => {
    const message =
      "Congratulations! You are selected for a Data Entry Internship, no interview needed. " +
      "Earn Rs 3000 per day. Pay a refundable deposit of Rs 999 within 2 hours. " +
      "Send your Aadhaar to hr.careers@gmail.com";

    const result = check(message);

    assert.equal(result.level, "High");
    assert.equal(result.score, 100);
    assert.ok(result.hits.length > 0);
    assert.equal(result.nextStep, nextSteps.High);
    assert.match(result.nextStep, /do not reply or pay/i);
    assert.match(result.nextStep, /1930/);
    assert.match(result.nextStep, /cybercrime\.gov\.in/i);
  });

  it("treats a normal interview message as Low risk with no hits", () => {
    const message =
      "Thank you for applying to our Software Intern role. " +
      "Your first-round technical interview is scheduled for next Tuesday. " +
      "Please confirm your availability through the candidate portal.";

    const result = check(message);

    assert.equal(result.level, "Low");
    assert.equal(result.score, 0);
    assert.deepEqual(result.hits, []);
    assert.equal(result.nextStep, nextSteps.Low);
  });

  it("ignores OTP and fee safety warnings", () => {
    const otpWarning =
      "Reminder: never share your OTP with anyone. Your interview is scheduled for Friday.";
    const otpResult = check(otpWarning);
    assert.equal(otpResult.level, "Low");
    assert.equal(otpResult.score, 0);
    assert.deepEqual(otpResult.hits, []);

    const feeWarning =
      "Please note that we will never ask you to pay a registration fee or security deposit. " +
      "Do not share your OTP, CVV, or bank account details.";
    const feeResult = check(feeWarning);
    assert.equal(feeResult.level, "Low");
    assert.equal(feeResult.score, 0);
    assert.deepEqual(feeResult.hits, []);
  });

  it("still flags scam demands following 'but' after a safety warning", () => {
    const feeAfterBut =
      "We will never ask you to pay a registration fee, but pay a refundable deposit of Rs 999 within 2 hours.";
    const feeResult = check(feeAfterBut);
    assert.equal(feeResult.level, "High");
    assert.ok(feeResult.score >= 60);
    assert.ok(feeResult.hits.some((hit) => /refundable deposit/i.test(hit.text)));

    const otpAfterBut =
      "Never share your OTP with anyone, but send your OTP to confirm your seat.";
    const otpResult = check(otpAfterBut);
    assert.equal(otpResult.level, "Medium");
    assert.ok(otpResult.score >= 30);
    assert.ok(otpResult.hits.some((hit) => /otp/i.test(hit.text)));
  });

  it("flags lookalike links and other suspicious URLs", () => {
    const lookalike = check("Apply now at https://amazon-careers.com/jobs");
    assert.equal(lookalike.level, "Medium");
    assert.ok(lookalike.hits.some((hit) => /lookalike/i.test(hit.reason)));
    assert.equal(lookalike.nextStep, nextSteps.Medium);

    const lookalikeTld = check("Complete your application at https://amazon-careers.xyz/offer");
    assert.equal(lookalikeTld.level, "High");
    assert.ok(lookalikeTld.hits.some((hit) => /lookalike/i.test(hit.reason)));
    assert.ok(lookalikeTld.hits.some((hit) => /\.xyz/i.test(hit.reason)));

    const rawIp = check("Verify your details at http://192.168.1.1/login");
    assert.equal(rawIp.level, "Medium");
    assert.ok(rawIp.hits.some((hit) => /ip address/i.test(hit.reason)));

    const punycode = check("Sign in at https://xn--pple-43d.com/apply");
    assert.equal(punycode.level, "Medium");
    assert.ok(punycode.hits.some((hit) => /xn--/i.test(hit.reason)));

    const suspiciousTlds = [
      "https://jobs-portal.top/apply",
      "https://hiring-now.click/form",
      "https://campus-drive.buzz/register",
    ];
    for (const url of suspiciousTlds) {
      const result = check(`Open ${url}`);
      assert.equal(result.level, "Medium", `expected Medium for ${url}`);
      assert.ok(result.hits.some((hit) => /\.xyz|\.top|\.click|\.buzz/i.test(hit.reason)));
    }

    const official = check("View the role on https://careers.amazon.com/en/jobs");
    assert.equal(official.level, "Low");
    assert.ok(!official.hits.some((hit) => /lookalike/i.test(hit.reason)));
  });

  it("exports next-step messages for every risk level", () => {
    assert.ok(nextSteps.Low.length > 0);
    assert.ok(nextSteps.Medium.length > 0);
    assert.ok(nextSteps.High.length > 0);
  });
});

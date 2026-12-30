import assert from "node:assert/strict";
import test from "node:test";
import { canCustomerCancelBooking } from "./booking-policy.js";

test("a customer can cancel their own pending booking", () => {
  assert.equal(
    canCustomerCancelBooking(
      { customerId: "customer-1", status: "pending" },
      "customer-1",
    ),
    true,
  );
});

test("a customer cannot cancel another customer's pending booking", () => {
  assert.equal(
    canCustomerCancelBooking(
      { customerId: "customer-2", status: "pending" },
      "customer-1",
    ),
    false,
  );
});

test("only pending bookings can be cancelled", () => {
  for (const status of ["accepted", "rejected", "cancelled"]) {
    assert.equal(
      canCustomerCancelBooking(
        { customerId: "customer-1", status },
        "customer-1",
      ),
      false,
      `status ${status} must not be cancellable`,
    );
  }
});

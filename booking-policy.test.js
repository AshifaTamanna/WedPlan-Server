import assert from "node:assert/strict";
import test from "node:test";
import {
  canCustomerCancelBooking,
  isDateAvailableForBooking,
} from "./booking-policy.js";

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

test("an accepted booking reserves that service date", () => {
  const bookings = [
    {
      serviceId: "service-1",
      eventDate: "2027-06-12",
      status: "accepted",
    },
  ];
  assert.equal(
    isDateAvailableForBooking(bookings, "service-1", "2027-06-12"),
    false,
  );
  assert.equal(
    isDateAvailableForBooking(bookings, "service-1", "2027-06-13"),
    true,
  );
  assert.equal(
    isDateAvailableForBooking(
      [{ ...bookings[0], status: "pending" }],
      "service-1",
      "2027-06-12",
    ),
    true,
  );
});

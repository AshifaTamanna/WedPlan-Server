import assert from "node:assert/strict";
import test from "node:test";
import {
  canCreateVendorService,
  canDowngradeVendorPlan,
  canManageVendorService,
  canVendorUpdateBooking,
  freeServiceLimit,
  isPublicService,
  premiumServiceLimit,
} from "./vendor-policy.js";

test("vendors can only manage services they own", () => {
  assert.equal(
    canManageVendorService({ vendorId: "vendor-1" }, "vendor-1"),
    true,
  );
  assert.equal(
    canManageVendorService({ vendorId: "vendor-2" }, "vendor-1"),
    false,
  );
});

test("vendors can accept or reject only their own pending bookings", () => {
  const booking = { vendorId: "vendor-1", status: "pending" };
  assert.equal(canVendorUpdateBooking(booking, "vendor-1", "accepted"), true);
  assert.equal(canVendorUpdateBooking(booking, "vendor-1", "rejected"), true);
  assert.equal(canVendorUpdateBooking(booking, "vendor-2", "accepted"), false);
  assert.equal(
    canVendorUpdateBooking({ ...booking, status: "accepted" }, "vendor-1", "rejected"),
    false,
  );
  assert.equal(canVendorUpdateBooking(booking, "vendor-1", "pending"), false);
});

test("only approved active vendor services appear publicly", () => {
  assert.equal(
    isPublicService({
      vendorId: "vendor-1",
      approvalStatus: "approved",
      availability: "active",
    }),
    true,
  );
  assert.equal(
    isPublicService({
      vendorId: "vendor-1",
      approvalStatus: "pending",
      availability: "active",
    }),
    false,
  );
  assert.equal(
    isPublicService({
      vendorId: "vendor-1",
      approvalStatus: "approved",
      availability: "paused",
    }),
    false,
  );
  assert.equal(isPublicService({ isActive: true }), true);
  assert.equal(isPublicService({ isActive: false }), false);
});

test("service slot limits are enforced for free and premium plans", () => {
  assert.equal(canCreateVendorService(freeServiceLimit - 1, "free"), true);
  assert.equal(canCreateVendorService(freeServiceLimit, "free"), false);
  assert.equal(canCreateVendorService(premiumServiceLimit - 1, "premium"), true);
  assert.equal(canCreateVendorService(premiumServiceLimit, "premium"), false);
});

test("downgrading is blocked while service usage exceeds the free plan", () => {
  assert.equal(canDowngradeVendorPlan(freeServiceLimit, "premium"), true);
  assert.equal(canDowngradeVendorPlan(freeServiceLimit + 1, "premium"), false);
  assert.equal(canDowngradeVendorPlan(premiumServiceLimit, "free"), true);
});

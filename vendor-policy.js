export const vendorServiceCategories = [
  "Photography",
  "Venues",
  "Decoration",
  "Catering",
  "Makeup",
  "Wedding Fashion",
];

export const freeServiceLimit = 3;
export const premiumServiceLimit = 10;

export function canManageVendorService(service, vendorId) {
  return service.vendorId === vendorId;
}

export function canVendorUpdateBooking(booking, vendorId, status) {
  return (
    booking.vendorId === vendorId &&
    booking.status === "pending" &&
    (status === "accepted" || status === "rejected")
  );
}

export function isPublicService(service) {
  if (service.isActive === false) return false;
  if (!service.vendorId) return true;
  return (
    service.approvalStatus === "approved" &&
    service.availability === "active"
  );
}

export function canCreateVendorService(usedSlots, plan) {
  const limit = plan === "premium" ? premiumServiceLimit : freeServiceLimit;
  return usedSlots < limit;
}

export function canDowngradeVendorPlan(usedSlots, currentPlan) {
  return currentPlan !== "premium" || usedSlots <= freeServiceLimit;
}

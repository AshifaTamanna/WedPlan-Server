export function canCustomerCancelBooking(booking, customerId) {
  return booking.customerId === customerId && booking.status === "pending";
}

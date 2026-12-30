export function canCustomerCancelBooking(booking, customerId) {
  return booking.customerId === customerId && booking.status === "pending";
}

export function isDateAvailableForBooking(bookings, serviceId, eventDate) {
  return !bookings.some(
    (booking) =>
      booking.serviceId === serviceId &&
      booking.eventDate === eventDate &&
      booking.status === "accepted",
  );
}

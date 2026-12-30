import express from "express";
import cors from "cors";
import { MongoClient, ObjectId } from "mongodb";
import { betterAuth } from "better-auth";
import { fromNodeHeaders, toNodeHandler } from "better-auth/node";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import "dotenv/config";
import { seedServiceCatalog } from "./service-catalog.js";
import { canCustomerCancelBooking } from "./booking-policy.js";

const app = express();

const port = process.env.PORT || 5000;
const {
  BETTER_AUTH_DB_URL,
  BETTER_AUTH_SECRET,
  BETTER_AUTH_URL,
} = process.env;

if (!BETTER_AUTH_DB_URL) {
  throw new Error('BETTER_AUTH_DB_URL must be set in the environment.');
}
if (!BETTER_AUTH_SECRET || !BETTER_AUTH_URL) {
  throw new Error('BETTER_AUTH_SECRET and BETTER_AUTH_URL must be set in the environment.');
}

const client = new MongoClient(BETTER_AUTH_DB_URL);
export async function connectToMongoDB() {
  await client.connect();
  console.log("You successfully connected to MongoDB!");
  return client;
}
const connectedClient = await connectToMongoDB();
const db = connectedClient.db();
await seedServiceCatalog(db);

const frontendUrl = process.env.FRONTEND_URL || "http://localhost:3000";
const auth = betterAuth({
  baseURL: BETTER_AUTH_URL,
  secret: BETTER_AUTH_SECRET,
  database: mongodbAdapter(db, { client }),
  emailAndPassword: {
    enabled: true,
  },
  trustedOrigins: [frontendUrl],
  user: {
    additionalFields: {
      role: {
        type: ["customer", "vendor"],
        required: true,
        input: true,
      },
      phoneNumber: {
        type: "string",
        required: false,
        input: true,
      },
      address: {
        type: "string",
        required: false,
        input: true,
      },
    },
  },
});

app.use(cors({ origin: frontendUrl, credentials: true }));
app.all("/api/auth/*splat", toNodeHandler(auth));
app.use(express.json());

async function getCustomer(req, res) {
  const session = await auth.api.getSession({
    headers: fromNodeHeaders(req.headers),
  });

  if (!session) {
    res.status(401).json({ error: "Please sign in to continue." });
    return null;
  }

  if (session.user.role !== "customer") {
    res.status(403).json({ error: "A customer account is required." });
    return null;
  }

  return session.user;
}

function serializeBooking(booking) {
  const { _id, ...data } = booking;
  return { ...data, id: _id.toString() };
}

function parseBookingId(value) {
  return ObjectId.isValid(value) ? new ObjectId(value) : null;
}

function serviceQuery(serviceId) {
  const identifiers = [{ id: serviceId }, { _id: serviceId }];
  if (ObjectId.isValid(serviceId)) {
    identifiers.push({ _id: new ObjectId(serviceId) });
  }
  return {
    $and: [
      { $or: identifiers },
      { isActive: { $ne: false } },
    ],
  };
}

function serializeService(service) {
  return {
    id: service.id ?? service._id.toString(),
    category: service.category,
    name: service.name,
    location: service.location,
    vendor: service.vendor,
    initials: service.initials,
    price: service.price,
    image: service.image,
    ...(service.rating !== undefined ? { rating: service.rating } : {}),
    ...(service.reviewCount !== undefined
      ? { reviewCount: service.reviewCount }
      : {}),
    ...(service.featured !== undefined ? { featured: service.featured } : {}),
    ...(service.gallery ? { gallery: service.gallery } : {}),
    ...(service.details ? { details: service.details } : {}),
  };
}

function isValidEventDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }

  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

app.get("/api/services", async (_req, res) => {
  const services = await db
    .collection("services")
    .find({ isActive: { $ne: false } })
    .sort({ featured: -1, name: 1 })
    .toArray();

  res.json(services.map(serializeService));
});

app.get("/api/services/:serviceId", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const service = await db
    .collection("services")
    .findOne(serviceQuery(req.params.serviceId));

  if (!service) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  res.json(serializeService(service));
});

app.get("/api/customer/bookings", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const bookings = await db
    .collection("bookings")
    .find({ customerId: customer.id })
    .sort({ requestedAt: -1 })
    .toArray();

  res.json(bookings.map(serializeBooking));
});

app.post("/api/customer/bookings", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const { serviceId, eventDate, eventLocation, notes = "" } = req.body ?? {};
  if (
    typeof serviceId !== "string" ||
    !isValidEventDate(eventDate) ||
    typeof eventLocation !== "string" ||
    !eventLocation.trim() ||
    eventLocation.trim().length > 300 ||
    typeof notes !== "string" ||
    notes.length > 2000
  ) {
    res.status(400).json({ error: "Enter a valid service, event date, and location." });
    return;
  }

  const service = await db.collection("services").findOne(serviceQuery(serviceId));
  if (!service) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  const requestedAt = new Date();
  const booking = {
    customerId: customer.id,
    customerName: customer.name,
    customerEmail: customer.email,
    serviceId: service.id ?? service._id.toString(),
    service: {
      ...serializeService(service),
    },
    eventDate,
    eventLocation: eventLocation.trim(),
    notes: notes.trim(),
    status: "pending",
    requestedAt,
    updatedAt: requestedAt,
  };

  const result = await db.collection("bookings").insertOne(booking);
  res.status(201).json(serializeBooking({ ...booking, _id: result.insertedId }));
});

app.get("/api/customer/bookings/:bookingId", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const id = parseBookingId(req.params.bookingId);
  if (!id) {
    res.status(404).json({ error: "Booking not found." });
    return;
  }

  const booking = await db.collection("bookings").findOne({
    _id: id,
    customerId: customer.id,
  });
  if (!booking) {
    res.status(404).json({ error: "Booking not found." });
    return;
  }

  res.json(serializeBooking(booking));
});

app.patch("/api/customer/bookings/:bookingId/cancel", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const id = parseBookingId(req.params.bookingId);
  if (!id) {
    res.status(404).json({ error: "Booking not found." });
    return;
  }

  const bookings = db.collection("bookings");
  const ownedBooking = await bookings.findOne({
    _id: id,
    customerId: customer.id,
  });
  if (!ownedBooking) {
    res.status(404).json({ error: "Booking not found." });
    return;
  }
  if (!canCustomerCancelBooking(ownedBooking, customer.id)) {
    res.status(409).json({ error: "Only pending bookings can be cancelled." });
    return;
  }

  const cancelledAt = new Date();
  const result = await bookings.updateOne(
    { _id: id, customerId: customer.id, status: "pending" },
    { $set: { status: "cancelled", updatedAt: cancelledAt } },
  );
  if (result.modifiedCount !== 1) {
    res.status(409).json({ error: "This booking can no longer be cancelled." });
    return;
  }

  res.json(
    serializeBooking({
      ...ownedBooking,
      status: "cancelled",
      updatedAt: cancelledAt,
    }),
  );
});

app.get("/api/customer/favorites", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const favoriteRecord = await db
    .collection("customerFavorites")
    .findOne({ _id: customer.id });
  const serviceIds = Array.isArray(favoriteRecord?.serviceIds)
    ? [...new Set(favoriteRecord.serviceIds.filter((id) => typeof id === "string"))]
    : [];

  if (serviceIds.length === 0) {
    res.json([]);
    return;
  }

  const serviceQueries = serviceIds.flatMap((id) => [
    { id },
    { _id: id },
    ...(ObjectId.isValid(id) ? [{ _id: new ObjectId(id) }] : []),
  ]);
  const services = await db
    .collection("services")
    .find({
      $and: [
        { $or: serviceQueries },
        { isActive: { $ne: false } },
      ],
    })
    .toArray();
  const servicesById = new Map(
    services.map((service) => [
      String(service.id ?? service._id),
      serializeService(service),
    ]),
  );

  res.json(serviceIds.map((id) => servicesById.get(id)).filter(Boolean));
});

app.post("/api/customer/favorites/:serviceId", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const serviceId = req.params.serviceId;
  if (!serviceId.trim() || serviceId.length > 200) {
    res.status(400).json({ error: "A valid service is required." });
    return;
  }

  const service = await db
    .collection("services")
    .findOne(serviceQuery(serviceId));
  if (!service) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  await db.collection("customerFavorites").updateOne(
    { _id: customer.id },
    {
      $addToSet: { serviceIds: serviceId },
      $set: { updatedAt: new Date() },
    },
    { upsert: true },
  );

  res.status(204).end();
});

app.delete("/api/customer/favorites/:serviceId", async (req, res) => {
  const customer = await getCustomer(req, res);
  if (!customer) return;

  const serviceId = req.params.serviceId;
  if (!serviceId.trim() || serviceId.length > 200) {
    res.status(400).json({ error: "A valid service is required." });
    return;
  }

  await db.collection("customerFavorites").updateOne(
    { _id: customer.id },
    {
      $pull: { serviceIds: serviceId },
      $set: { updatedAt: new Date() },
    },
  );

  res.status(204).end();
});

app.get("/", (req, res) => {
  res.send("WedPlan Backend Server is Running!");
});

app.use((error, _req, res, next) => {
  console.error("API request failed:", error);
  if (res.headersSent) {
    next(error);
    return;
  }
  res.status(500).json({ error: "The request could not be completed." });
});

app.listen(port, () => {
  console.log(`WedPlan Server running on port ${port}`);
});

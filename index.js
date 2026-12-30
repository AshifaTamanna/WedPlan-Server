import express from "express";
import cors from "cors";
import { MongoClient, ObjectId } from "mongodb";
import { betterAuth } from "better-auth";
import { APIError } from "better-auth/api";
import { fromNodeHeaders, toNodeHandler } from "better-auth/node";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import "dotenv/config";
import { seedServiceCatalog } from "./service-catalog.js";
import { canCustomerCancelBooking } from "./booking-policy.js";
import {
  canCreateVendorService,
  canDowngradeVendorPlan,
  canManageVendorService,
  canVendorUpdateBooking,
  freeServiceLimit,
  isPublicService,
  premiumServiceLimit,
  vendorServiceCategories,
} from "./vendor-policy.js";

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
        type: ["customer", "vendor", "admin"],
        required: true,
        input: true,
      },
      isBlocked: {
        type: "boolean",
        required: false,
        input: false,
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
  databaseHooks: {
    user: {
      create: {
        before: async (createdUser) => {
          if (
            createdUser.role === "admin" &&
            String(createdUser.email).toLowerCase() !==
              String(process.env.ADMIN_EMAIL ?? "").trim().toLowerCase()
          ) {
            throw new APIError("FORBIDDEN", {
              message: "Administrator accounts cannot be registered publicly.",
            });
          }
        },
      },
      update: {
        before: async (updatedUser) => {
          if (Object.hasOwn(updatedUser, "role")) {
            throw new APIError("FORBIDDEN", {
              message: "Account roles cannot be changed after registration.",
            });
          }
        },
      },
    },
  },
});

async function provisionInitialAdmin() {
  const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;
  if (!email || !password) return;

  const existing = await db.collection("user").findOne({
    email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, $options: "i" },
  });
  if (existing) {
    if (existing.role !== "admin") {
      await db.collection("user").updateOne(
        { _id: existing._id },
        { $set: { role: "admin", isBlocked: false } },
      );
    }
    return;
  }

  await auth.api.signUpEmail({
    body: {
      name: "WedPlan Administrator",
      email,
      password,
      role: "admin",
      isBlocked: false,
    },
  });
  await db.collection("user").updateOne(
    { email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, $options: "i" } },
    { $set: { role: "admin", isBlocked: false } },
  );
  console.log("Initial administrator account provisioned.");
}

await provisionInitialAdmin();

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
  if (session.user.isBlocked) {
    res.status(403).json({ error: "This account has been blocked." });
    return null;
  }

  if (session.user.role !== "customer") {
    res.status(403).json({ error: "A customer account is required." });
    return null;
  }

  return session.user;
}

async function getVendor(req, res) {
  const session = await auth.api.getSession({
    headers: fromNodeHeaders(req.headers),
  });

  if (!session) {
    res.status(401).json({ error: "Please sign in to continue." });
    return null;
  }
  if (session.user.isBlocked) {
    res.status(403).json({ error: "This account has been blocked." });
    return null;
  }

  if (session.user.role !== "vendor") {
    res.status(403).json({ error: "A vendor account is required." });
    return null;
  }

  return session.user;
}

async function getAdmin(req, res) {
  const session = await auth.api.getSession({
    headers: fromNodeHeaders(req.headers),
  });

  if (!session) {
    res.status(401).json({ error: "Please sign in to continue." });
    return null;
  }
  if (session.user.isBlocked) {
    res.status(403).json({ error: "This account has been blocked." });
    return null;
  }
  if (session.user.role !== "admin") {
    res.status(403).json({ error: "An administrator account is required." });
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

function publicServiceFilter() {
  return {
    isActive: { $ne: false },
    $or: [
      { vendorId: { $exists: false } },
      { vendorId: null },
      { approvalStatus: "approved", availability: "active" },
    ],
  };
}

function serviceQuery(serviceId) {
  const identifiers = [{ id: serviceId }, { _id: serviceId }];
  if (ObjectId.isValid(serviceId)) {
    identifiers.push({ _id: new ObjectId(serviceId) });
  }
  return {
    $and: [
      { $or: identifiers },
      publicServiceFilter(),
    ],
  };
}

function serviceIdQuery(serviceId) {
  return {
    $or: [
      { id: serviceId },
      { _id: serviceId },
      ...(ObjectId.isValid(serviceId)
        ? [{ _id: new ObjectId(serviceId) }]
        : []),
    ],
  };
}

function assetUrl(assetId) {
  return new URL(
    `/api/vendor/assets/${encodeURIComponent(assetId)}`,
    BETTER_AUTH_URL,
  ).toString();
}

function initialsFor(name) {
  return name
    .trim()
    .split(/\s+/)
    .map((part) => part[0])
    .slice(0, 2)
    .join("")
    .toUpperCase();
}

async function getVendorProfile(vendor) {
  const profile = await db
    .collection("vendorProfiles")
    .findOne({ vendorId: vendor.id });

  return {
    vendorId: vendor.id,
    ownerName: profile?.ownerName ?? vendor.name,
    email: vendor.email,
    phoneNumber: profile?.phoneNumber ?? vendor.phoneNumber ?? "",
    businessName: profile?.businessName ?? "",
    category: profile?.category ?? "",
    location: profile?.location ?? "",
    description: profile?.description ?? "",
    profileImageUrl: profile?.profileImageAssetId
      ? assetUrl(profile.profileImageAssetId)
      : null,
    businessLogoUrl: profile?.businessLogoAssetId
      ? assetUrl(profile.businessLogoAssetId)
      : null,
    profileImageAssetId: profile?.profileImageAssetId ?? null,
    businessLogoAssetId: profile?.businessLogoAssetId ?? null,
    plan: profile?.plan === "premium" ? "premium" : "free",
    createdAt: profile?.createdAt ?? null,
    updatedAt: profile?.updatedAt ?? null,
  };
}

async function getVendorSubscription(vendor) {
  const [profile, vendorServices] = await Promise.all([
    db.collection("vendorProfiles").findOne({ vendorId: vendor.id }),
    db.collection("services").find({ vendorId: vendor.id }).toArray(),
  ]);
  const usedSlots = vendorServices.filter(isPublicService).length;
  const plan = profile?.plan === "premium" ? "premium" : "free";
  const limit = plan === "premium" ? premiumServiceLimit : freeServiceLimit;

  return {
    currentPlan: plan,
    planPriceBdt: plan === "free" ? 0 : null,
    premiumPriceBdt: null,
    serviceLimit: limit,
    serviceSlotsUsed: usedSlots,
    serviceSlotsRemaining: Math.max(0, limit - usedSlots),
    planValidity: plan === "free" ? "No expiry" : "Not configured",
    paymentAvailable: false,
    plans: [
      {
        id: "free",
        priceBdt: 0,
        serviceLimit: freeServiceLimit,
        validity: "No expiry",
      },
      {
        id: "premium",
        priceBdt: null,
        serviceLimit: premiumServiceLimit,
        validity: "Pricing and billing period not configured",
      },
    ],
  };
}

function serializeVendorService(service) {
  const priceBdt =
    service.priceBdt ?? Number(String(service.price).replace(/[^\d.]/g, ""));
  if (!Number.isFinite(priceBdt)) {
    throw new Error("A vendor service has an invalid BDT price.");
  }

  return {
    ...serializeService(service),
    vendorId: service.vendorId,
    description: service.description ?? "",
    priceBdt,
    approvalStatus: service.approvalStatus ?? "approved",
    availability: service.availability ?? "active",
    imageAssetIds: service.imageAssetIds ?? [],
    createdAt: service.createdAt ?? null,
    updatedAt: service.updatedAt ?? null,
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

async function getOwnedAssets(vendorId, assetIds) {
  if (
    !Array.isArray(assetIds) ||
    assetIds.length < 1 ||
    assetIds.length > 6 ||
    assetIds.some((assetId) => typeof assetId !== "string" || !ObjectId.isValid(assetId))
  ) {
    return null;
  }

  const uniqueIds = [...new Set(assetIds)];
  if (uniqueIds.length !== assetIds.length) return null;

  const assets = await db
    .collection("vendorAssets")
    .find({
      _id: { $in: uniqueIds.map((assetId) => new ObjectId(assetId)) },
      vendorId,
    })
    .project({ _id: 1 })
    .toArray();

  return assets.length === uniqueIds.length ? uniqueIds : null;
}

function readVendorServiceInput(body) {
  const name = typeof body?.name === "string" ? body.name.trim() : "";
  const category = typeof body?.category === "string" ? body.category : "";
  const description =
    typeof body?.description === "string" ? body.description.trim() : "";
  const location = typeof body?.location === "string" ? body.location.trim() : "";
  const priceBdt = Number(body?.priceBdt);
  const availability = body?.availability ?? "active";

  if (
    !name ||
    name.length > 140 ||
    !vendorServiceCategories.includes(category) ||
    !description ||
    description.length > 5000 ||
    !location ||
    location.length > 200 ||
    !Number.isFinite(priceBdt) ||
    priceBdt <= 0 ||
    priceBdt > 100000000 ||
    !["active", "paused", "hidden"].includes(availability)
  ) {
    return null;
  }

  return { name, category, description, location, priceBdt, availability };
}

function formatPrice(priceBdt) {
  return `BDT ${new Intl.NumberFormat("en-BD").format(priceBdt)}`;
}

function hasValidImageSignature(data, contentType) {
  if (contentType === "image/jpeg") {
    return data.length >= 3 && data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff;
  }
  if (contentType === "image/png") {
    return data.subarray(0, 8).equals(
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    );
  }
  return (
    contentType === "image/webp" &&
    data.length >= 12 &&
    data.toString("ascii", 0, 4) === "RIFF" &&
    data.toString("ascii", 8, 12) === "WEBP"
  );
}

app.get("/api/services", async (_req, res) => {
  const services = await db
    .collection("services")
    .find(publicServiceFilter())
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

  const acceptedForDate = await db.collection("bookings").findOne({
    serviceId: service.id ?? service._id.toString(),
    eventDate,
    status: "accepted",
  });
  if (acceptedForDate) {
    res.status(409).json({
      error: "This service is already booked for the selected date.",
    });
    return;
  }

  const requestedAt = new Date();
  const booking = {
    customerId: customer.id,
    customerName: customer.name,
    customerEmail: customer.email,
    vendorId: service.vendorId ?? null,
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
        publicServiceFilter(),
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

app.post(
  "/api/vendor/assets",
  express.raw({ type: ["image/jpeg", "image/png", "image/webp"], limit: "5mb" }),
  async (req, res) => {
    const vendor = await getVendor(req, res);
    if (!vendor) return;

    const contentType = req.headers["content-type"];
    if (
      !["image/jpeg", "image/png", "image/webp"].includes(contentType) ||
      !Buffer.isBuffer(req.body) ||
      req.body.length === 0 ||
      !hasValidImageSignature(req.body, contentType)
    ) {
      res.status(415).json({ error: "Upload a JPG, PNG, or WebP image." });
      return;
    }

    const result = await db.collection("vendorAssets").insertOne({
      vendorId: vendor.id,
      contentType,
      data: req.body,
      createdAt: new Date(),
    });

    const assetId = result.insertedId.toString();
    res.status(201).json({ assetId, url: assetUrl(assetId) });
  },
);

app.get("/api/vendor/assets/:assetId", async (req, res) => {
  const id = parseBookingId(req.params.assetId);
  if (!id) {
    res.status(404).json({ error: "Image not found." });
    return;
  }

  const asset = await db.collection("vendorAssets").findOne({ _id: id });
  if (!asset) {
    res.status(404).json({ error: "Image not found." });
    return;
  }

  const binary = asset.data;
  const data = Buffer.isBuffer(binary)
    ? binary
    : Buffer.from(
        binary.buffer.subarray(
          0,
          typeof binary.position === "number"
            ? binary.position
            : binary.buffer.length,
        ),
      );

  res
    .type(asset.contentType)
    .set("Cache-Control", "public, max-age=31536000, immutable")
    .send(data);
});

app.get("/api/vendor/profile", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;
  res.json(await getVendorProfile(vendor));
});

app.put("/api/vendor/profile", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const body = req.body ?? {};
  const ownerName =
    typeof body.ownerName === "string" ? body.ownerName.trim() : "";
  const phoneNumber =
    typeof body.phoneNumber === "string" ? body.phoneNumber.trim() : "";
  const businessName =
    typeof body.businessName === "string" ? body.businessName.trim() : "";
  const category = typeof body.category === "string" ? body.category : "";
  const location = typeof body.location === "string" ? body.location.trim() : "";
  const description =
    typeof body.description === "string" ? body.description.trim() : "";
  const profileImageAssetId = body.profileImageAssetId ?? null;
  const businessLogoAssetId = body.businessLogoAssetId ?? null;
  const imageAssetIds = [profileImageAssetId, businessLogoAssetId].filter(Boolean);

  if (
    !ownerName ||
    ownerName.length > 120 ||
    !/^[+()\d.\s-]{7,25}$/.test(phoneNumber) ||
    !businessName ||
    businessName.length > 160 ||
    !vendorServiceCategories.includes(category) ||
    !location ||
    location.length > 200 ||
    description.length > 5000 ||
    (profileImageAssetId !== null &&
      (typeof profileImageAssetId !== "string" ||
        !ObjectId.isValid(profileImageAssetId))) ||
    (businessLogoAssetId !== null &&
      (typeof businessLogoAssetId !== "string" ||
        !ObjectId.isValid(businessLogoAssetId))) ||
    imageAssetIds.some(
      (assetId) => typeof assetId !== "string" || !ObjectId.isValid(assetId),
    )
  ) {
    res.status(400).json({ error: "Enter valid vendor and business details." });
    return;
  }

  if (imageAssetIds.length) {
    const ownedAssets = await db
      .collection("vendorAssets")
      .countDocuments({
        _id: { $in: imageAssetIds.map((assetId) => new ObjectId(assetId)) },
        vendorId: vendor.id,
      });
    if (ownedAssets !== new Set(imageAssetIds).size) {
      res.status(400).json({ error: "Select images uploaded to this account." });
      return;
    }
  }

  await db.collection("vendorProfiles").updateOne(
    { vendorId: vendor.id },
    {
      $set: {
        ownerName,
        phoneNumber,
        businessName,
        category,
        location,
        description,
        profileImageAssetId,
        businessLogoAssetId,
        updatedAt: new Date(),
      },
      $setOnInsert: {
        vendorId: vendor.id,
        plan: "free",
        createdAt: new Date(),
      },
    },
    { upsert: true },
  );

  res.json(await getVendorProfile(vendor));
});

app.get("/api/vendor/subscription", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;
  res.json(await getVendorSubscription(vendor));
});

app.patch("/api/vendor/subscription", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;
  if (req.body?.plan !== "free") {
    res.status(501).json({
      error: "Premium checkout is not configured. No payment was made.",
    });
    return;
  }

  const currentSubscription = await getVendorSubscription(vendor);
  if (
    !canDowngradeVendorPlan(
      currentSubscription.serviceSlotsUsed,
      currentSubscription.currentPlan,
    )
  ) {
    res.status(409).json({
      error: `Reduce your services to ${freeServiceLimit} or fewer before downgrading.`,
    });
    return;
  }

  await db.collection("vendorProfiles").updateOne(
    { vendorId: vendor.id },
    {
      $set: { plan: "free", updatedAt: new Date() },
      $setOnInsert: { vendorId: vendor.id, createdAt: new Date() },
    },
    { upsert: true },
  );

  res.json(await getVendorSubscription(vendor));
});

app.get("/api/vendor/services", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const services = await db
    .collection("services")
    .find({ vendorId: vendor.id })
    .sort({ createdAt: -1 })
    .toArray();
  res.json(services.map(serializeVendorService));
});

app.get("/api/vendor/services/:serviceId", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const service = await db.collection("services").findOne({
    $and: [serviceIdQuery(req.params.serviceId), { vendorId: vendor.id }],
  });
  if (!service || !canManageVendorService(service, vendor.id)) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  res.json(serializeVendorService(service));
});

app.post("/api/vendor/services", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const input = readVendorServiceInput(req.body);
  if (!input) {
    res.status(400).json({ error: "Enter valid service details and pricing." });
    return;
  }

  const imageAssetIds = await getOwnedAssets(
    vendor.id,
    req.body?.imageAssetIds,
  );
  if (!imageAssetIds) {
    res.status(400).json({
      error: "Upload between one and six service images before submitting.",
    });
    return;
  }

  const profile = await getVendorProfile(vendor);
  if (!profile.businessName) {
    res.status(409).json({
      error: "Complete your business profile before submitting a service.",
    });
    return;
  }

  const services = db.collection("services");
  const vendorServices = await services
    .find({ vendorId: vendor.id })
    .toArray();
  const usedSlots = vendorServices.filter(isPublicService).length;
  if (!canCreateVendorService(usedSlots, profile.plan)) {
    res.status(409).json({
      error: `Your ${profile.plan} plan allows ${profile.plan === "premium" ? premiumServiceLimit : freeServiceLimit} services. Manage your plan to add another.`,
    });
    return;
  }

  const now = new Date();
  const imageUrls = imageAssetIds.map(assetUrl);
  const service = {
    vendorId: vendor.id,
    vendor: profile.businessName,
    initials: initialsFor(profile.businessName),
    category: input.category,
    name: input.name,
    description: input.description,
    location: input.location,
    price: formatPrice(input.priceBdt),
    priceBdt: input.priceBdt,
    image: imageUrls[0],
    gallery: imageUrls.slice(1),
    imageAssetIds,
    approvalStatus: "pending",
    availability: input.availability,
    isActive: false,
    featured: false,
    createdAt: now,
    updatedAt: now,
  };
  const result = await services.insertOne(service);
  res
    .status(201)
    .json(serializeVendorService({ ...service, _id: result.insertedId }));
});

app.put("/api/vendor/services/:serviceId", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const services = db.collection("services");
  const existing = await services.findOne({
    $and: [serviceIdQuery(req.params.serviceId), { vendorId: vendor.id }],
  });
  if (!existing || !canManageVendorService(existing, vendor.id)) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  const input = readVendorServiceInput(req.body);
  if (!input) {
    res.status(400).json({ error: "Enter valid service details and pricing." });
    return;
  }

  const imageAssetIds = await getOwnedAssets(
    vendor.id,
    req.body?.imageAssetIds,
  );
  if (!imageAssetIds) {
    res.status(400).json({
      error: "Upload between one and six service images before submitting.",
    });
    return;
  }

  const imageUrls = imageAssetIds.map(assetUrl);
  const materialChange =
    existing.name !== input.name ||
    existing.category !== input.category ||
    existing.description !== input.description ||
    existing.location !== input.location ||
    existing.priceBdt !== input.priceBdt ||
    JSON.stringify(existing.imageAssetIds ?? []) !== JSON.stringify(imageAssetIds);
  const approvalStatus = materialChange
    ? "pending"
    : existing.approvalStatus ?? "approved";
  const updatedAt = new Date();

  await services.updateOne(
    { _id: existing._id, vendorId: vendor.id },
    {
      $set: {
        vendor: existing.vendor,
        category: input.category,
        name: input.name,
        description: input.description,
        location: input.location,
        price: formatPrice(input.priceBdt),
        priceBdt: input.priceBdt,
        image: imageUrls[0],
        gallery: imageUrls.slice(1),
        imageAssetIds,
        availability: input.availability,
        approvalStatus,
        isActive: approvalStatus === "approved" && input.availability === "active",
        updatedAt,
      },
    },
  );

  res.json(
    serializeVendorService({
      ...existing,
      ...input,
      price: formatPrice(input.priceBdt),
      priceBdt: input.priceBdt,
      image: imageUrls[0],
      gallery: imageUrls.slice(1),
      imageAssetIds,
      approvalStatus,
      isActive: approvalStatus === "approved" && input.availability === "active",
      updatedAt,
    }),
  );
});

app.delete("/api/vendor/services/:serviceId", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const services = db.collection("services");
  const existing = await services.findOne({
    $and: [serviceIdQuery(req.params.serviceId), { vendorId: vendor.id }],
  });
  if (!existing || !canManageVendorService(existing, vendor.id)) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  await services.deleteOne({ _id: existing._id, vendorId: vendor.id });
  res.status(204).end();
});

app.get("/api/vendor/bookings", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const bookings = await db
    .collection("bookings")
    .find({ vendorId: vendor.id })
    .sort({ requestedAt: -1 })
    .toArray();
  res.json(bookings.map(serializeBooking));
});

app.patch("/api/vendor/bookings/:bookingId/status", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const id = parseBookingId(req.params.bookingId);
  if (!id) {
    res.status(404).json({ error: "Booking not found." });
    return;
  }

  const status = req.body?.status;
  if (status !== "accepted" && status !== "rejected") {
    res.status(400).json({ error: "Choose an accepted or rejected status." });
    return;
  }

  const bookings = db.collection("bookings");
  const booking = await bookings.findOne({ _id: id, vendorId: vendor.id });
  if (!booking) {
    res.status(404).json({ error: "Booking not found." });
    return;
  }
  if (!canVendorUpdateBooking(booking, vendor.id, status)) {
    res.status(409).json({
      error: "Only pending bookings for your services can be updated.",
    });
    return;
  }

  if (status === "accepted") {
    const alreadyAccepted = await bookings.findOne({
      vendorId: vendor.id,
      serviceId: booking.serviceId,
      eventDate: booking.eventDate,
      status: "accepted",
      _id: { $ne: id },
    });
    if (alreadyAccepted) {
      res.status(409).json({
        error: "This service is already accepted for the selected event date.",
      });
      return;
    }
  }

  const updatedAt = new Date();
  const result = await bookings.updateOne(
    { _id: id, vendorId: vendor.id, status: "pending" },
    { $set: { status, updatedAt } },
  );
  if (result.modifiedCount !== 1) {
    res.status(409).json({ error: "This booking can no longer be updated." });
    return;
  }

  res.json(serializeBooking({ ...booking, status, updatedAt }));
});

app.get("/api/vendor/dashboard", async (req, res) => {
  const vendor = await getVendor(req, res);
  if (!vendor) return;

  const [services, bookings, subscription, profile] = await Promise.all([
    db
      .collection("services")
      .find({ vendorId: vendor.id })
      .sort({ createdAt: -1 })
      .toArray(),
    db
      .collection("bookings")
      .find({ vendorId: vendor.id })
      .sort({ requestedAt: -1 })
      .toArray(),
    getVendorSubscription(vendor),
    getVendorProfile(vendor),
  ]);

  res.json({
    profile,
    subscription,
    statistics: {
      totalServices: services.length,
      activeServices: services.filter(isPublicService).length,
      pendingBookings: bookings.filter((booking) => booking.status === "pending")
        .length,
      acceptedBookings: bookings.filter(
        (booking) => booking.status === "accepted",
      ).length,
    },
    recentServices: services.slice(0, 5).map(serializeVendorService),
    recentBookings: bookings.slice(0, 5).map(serializeBooking),
  });
});

app.get("/api/admin/dashboard", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;

  const [users, services, transactions] = await Promise.all([
    db.collection("user").find({}).toArray(),
    db.collection("services").find({}).toArray(),
    db.collection("transactions").find({}).toArray(),
  ]);
  const customers = users.filter((user) => user.role === "customer");
  const vendors = users.filter((user) => user.role === "vendor");
  const pendingServices = services.filter(
    (service) => (service.approvalStatus ?? "approved") === "pending",
  );
  const categoryCounts = {};
  for (const service of services) {
    const categoryAliases = {
      Photography: "Photography & Videography",
      "Photography & Videography": "Photography & Videography",
      Venues: "Wedding Venues",
      "Wedding Venues": "Wedding Venues",
      Decoration: "Decoration & Florist",
      "Decoration & Florist": "Decoration & Florist",
      Catering: "Catering Services",
      "Catering Services": "Catering Services",
      Makeup: "Makeup & Styling",
      "Makeup & Styling": "Makeup & Styling",
      "Wedding Fashion": "Wedding Fashion",
    };
    const category =
      categoryAliases[service.category] ?? service.category ?? "Uncategorized";
    categoryCounts[category] = (categoryCounts[category] ?? 0) + 1;
  }

  const successful = transactions.filter((item) => item.status === "successful");
  const pending = transactions.filter((item) => item.status === "pending");
  const failed = transactions.filter((item) => item.status === "failed");
  const revenue = successful.reduce(
    (total, item) => total + Number(item.amountBdt ?? item.amount ?? 0),
    0,
  );

  const recentActivity = [];
  for (const user of users) {
    if (user.role !== "customer" && user.role !== "vendor") continue;
    if (!user.createdAt) continue;
    recentActivity.push({
      id: `user-${user._id.toString()}`,
      type: "user",
      title:
        user.role === "vendor"
          ? "New vendor registration"
          : "New customer registration",
      description:
        user.role === "vendor"
          ? "A wedding professional joined the marketplace."
          : "A new customer joined WedPlan.",
      createdAt: user.createdAt,
    });
  }
  for (const service of services) {
    if (!service.createdAt) continue;
    recentActivity.push({
      id: `service-${service._id.toString()}`,
      type: "service",
      title: "New service submission",
      description: `${service.name ?? "A service"} was submitted for review.`,
      createdAt: service.createdAt,
    });
  }
  for (const transaction of transactions) {
    if (!transaction.createdAt) continue;
    recentActivity.push({
      id: `transaction-${transaction._id?.toString() ?? transaction.id ?? ""}`,
      type: "transaction",
      title:
        transaction.status === "successful"
          ? "Subscription payment"
          : "Subscription transaction",
      description: `${Number(transaction.amountBdt ?? transaction.amount ?? 0).toLocaleString("en-BD")} BDT payment recorded.`,
      createdAt: transaction.createdAt,
    });
  }
  recentActivity.sort(
    (a, b) => new Date(b.createdAt ?? 0) - new Date(a.createdAt ?? 0),
  );

  res.json({
    statistics: {
      totalUsers: users.length,
      totalVendors: vendors.length,
      totalCustomers: customers.length,
      totalServices: services.length,
      pendingServices: pendingServices.length,
      totalTransactions: transactions.length,
    },
    analytics: {
      servicesByCategory: categoryCounts,
      userDistribution: {
        customers: customers.length,
        vendors: vendors.length,
      },
      transactions: {
        volume: transactions.reduce(
          (total, item) => total + Number(item.amountBdt ?? item.amount ?? 0),
          0,
        ),
        successful: successful.length,
        pending: pending.length,
        failed: failed.length,
        revenue,
      },
    },
    pendingServiceApprovals: pendingServices
      .sort((a, b) => new Date(b.createdAt ?? 0) - new Date(a.createdAt ?? 0))
      .slice(0, 8)
      .map(serializeVendorService),
    recentActivity: recentActivity
      .slice(0, 8)
      .map((activity) => ({
        ...activity,
        createdAt:
          activity.createdAt instanceof Date
            ? activity.createdAt.toISOString()
            : activity.createdAt ?? null,
      })),
  });
});

app.get("/api/admin/users", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const search = String(req.query.search ?? "").trim();
  const role = String(req.query.role ?? "all").trim().toLowerCase();
  const status = String(req.query.status ?? "all").trim().toLowerCase();
  const page = Math.max(1, Number.parseInt(String(req.query.page ?? "1"), 10) || 1);
  const limit = Math.min(50, Math.max(1, Number.parseInt(String(req.query.limit ?? "10"), 10) || 10));

  const allUsers = await db.collection("user").find({}).sort({ createdAt: -1 }).toArray();
  const safeUsers = allUsers.map((user) => ({
    id: user._id.toString(),
    name: user.name ?? "",
    email: user.email ?? "",
    image: user.image ?? null,
    role: user.role ?? "customer",
    isBlocked: user.isBlocked === true,
    createdAt: user.createdAt ?? null,
  }));

  const filtered = safeUsers.filter((user) => {
    const matchesSearch =
      !search ||
      user.name.toLowerCase().includes(search.toLowerCase()) ||
      user.email.toLowerCase().includes(search.toLowerCase());
    const matchesRole =
      role === "all" || !["customer", "vendor", "admin"].includes(role)
        ? true
        : user.role === role;
    const matchesStatus =
      status === "active"
        ? !user.isBlocked
        : status === "blocked"
          ? user.isBlocked
          : true;
    return matchesSearch && matchesRole && matchesStatus;
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / limit));
  const currentPage = Math.min(page, totalPages);
  const users = filtered.slice((currentPage - 1) * limit, currentPage * limit);

  res.json({
    users,
    pagination: {
      page: currentPage,
      limit,
      total: filtered.length,
      totalPages,
    },
    statistics: {
      totalUsers: allUsers.length,
      totalVendors: allUsers.filter((user) => user.role === "vendor").length,
      totalCustomers: allUsers.filter((user) => user.role === "customer").length,
      blockedUsers: allUsers.filter((user) => user.isBlocked === true).length,
    },
  });
});

app.get("/api/admin/users/:userId", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  if (!ObjectId.isValid(req.params.userId)) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  const user = await db.collection("user").findOne({ _id: new ObjectId(req.params.userId) });
  if (!user) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  const role = user.role ?? "customer";
  let vendorProfile = null;
  if (role === "vendor") {
    const profile = await db.collection("vendorProfiles").findOne({
      vendorId: req.params.userId,
    });
    if (profile) {
      vendorProfile = {
        ownerName: profile.ownerName ?? user.name ?? "",
        businessName: profile.businessName ?? "",
        category: profile.category ?? "",
        location: profile.location ?? "",
        phoneNumber: profile.phoneNumber ?? user.phoneNumber ?? "",
        plan: profile.plan === "premium" ? "premium" : "free",
      };
    }
  }

  res.json({
    id: user._id.toString(),
    name: user.name ?? "",
    email: user.email ?? "",
    phoneNumber: user.phoneNumber ?? vendorProfile?.phoneNumber ?? "",
    image: user.image ?? null,
    role,
    isBlocked: user.isBlocked === true,
    createdAt: user.createdAt ?? null,
    vendorProfile,
  });
});

app.patch("/api/admin/users/:userId/status", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  if (!ObjectId.isValid(req.params.userId)) {
    res.status(404).json({ error: "User not found." });
    return;
  }
  if (req.params.userId === admin.id) {
    res.status(409).json({ error: "You cannot change your own account status." });
    return;
  }
  const target = await db.collection("user").findOne({
    _id: new ObjectId(req.params.userId),
  });
  if (!target) {
    res.status(404).json({ error: "User not found." });
    return;
  }
  if (target.role === "admin") {
    res.status(409).json({ error: "Administrator accounts cannot be blocked or unblocked." });
    return;
  }
  if (req.body?.isBlocked !== true && req.body?.isBlocked !== false) {
    res.status(400).json({ error: "A valid account status is required." });
    return;
  }
  const result = await db.collection("user").updateOne(
    { _id: new ObjectId(req.params.userId) },
    { $set: { isBlocked: req.body.isBlocked, updatedAt: new Date() } },
  );
  if (!result.matchedCount) {
    res.status(404).json({ error: "User not found." });
    return;
  }
  res.json({ id: req.params.userId, isBlocked: req.body.isBlocked });
});

app.get("/api/admin/services", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const search = String(req.query.search ?? "").trim();
  const category = String(req.query.category ?? "all").trim();
  const approvalStatus = String(req.query.approvalStatus ?? "all").trim().toLowerCase();
  const availability = String(req.query.availability ?? "all").trim().toLowerCase();
  const page = Math.max(1, Number.parseInt(String(req.query.page ?? "1"), 10) || 1);
  const limit = Math.min(50, Math.max(1, Number.parseInt(String(req.query.limit ?? "10"), 10) || 10));

  const allServices = await db.collection("services").find({}).sort({ createdAt: -1 }).toArray();
  const safeServices = allServices.map(serializeVendorService);
  const categoryAliases = {
    Photography: "Photography & Videography",
    Venues: "Wedding Venues",
    Decoration: "Decoration & Florist",
    Catering: "Catering Services",
    Makeup: "Makeup & Styling",
  };
  const normalizedCategory = (value) => categoryAliases[value] ?? value ?? "";

  const filtered = safeServices.filter((service) => {
    const matchesSearch =
      !search ||
      service.name.toLowerCase().includes(search.toLowerCase()) ||
      service.vendor.toLowerCase().includes(search.toLowerCase());
    const matchesCategory =
      category === "all" ||
      normalizedCategory(service.category) === category;
    const matchesApproval =
      approvalStatus === "all" ||
      service.approvalStatus === approvalStatus;
    const matchesAvailability =
      availability === "all" ||
      service.availability === availability;
    return matchesSearch && matchesCategory && matchesApproval && matchesAvailability;
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / limit));
  const currentPage = Math.min(page, totalPages);

  res.json({
    services: filtered.slice((currentPage - 1) * limit, currentPage * limit),
    pagination: {
      page: currentPage,
      limit,
      total: filtered.length,
      totalPages,
    },
    statistics: {
      totalServices: allServices.length,
      pendingApproval: allServices.filter(
        (service) => (service.approvalStatus ?? "approved") === "pending",
      ).length,
      approvedServices: allServices.filter(
        (service) => (service.approvalStatus ?? "approved") === "approved",
      ).length,
      rejectedServices: allServices.filter(
        (service) => service.approvalStatus === "rejected",
      ).length,
    },
  });
});

app.get("/api/admin/services/:serviceId", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const service = await db.collection("services").findOne(
    serviceIdQuery(req.params.serviceId),
  );
  if (!service) {
    res.status(404).json({ error: "Service not found." });
    return;
  }

  let vendorEmail = "";
  if (service.vendorId) {
    const vendor = await db.collection("user").findOne({
      _id: ObjectId.isValid(service.vendorId)
        ? new ObjectId(service.vendorId)
        : service.vendorId,
    });
    vendorEmail = vendor?.email ?? "";
  }
  res.json({
    ...serializeVendorService(service),
    vendorEmail,
    rejectionReason: service.rejectionReason ?? "",
  });
});

app.patch("/api/admin/services/:serviceId/status", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const id = req.params.serviceId;
  const approvalStatus = req.body?.approvalStatus;
  if (!["approved", "rejected"].includes(approvalStatus)) {
    res.status(400).json({ error: "Choose approved or rejected." });
    return;
  }
  const existing = await db.collection("services").findOne(serviceIdQuery(id));
  if (!existing) {
    res.status(404).json({ error: "Service not found." });
    return;
  }
  if ((existing.approvalStatus ?? "approved") !== "pending") {
    res.status(409).json({
      error: "Only pending services can be approved or rejected.",
    });
    return;
  }
  if (
    approvalStatus === "rejected" &&
    (typeof req.body?.rejectionReason !== "string" ||
      !req.body.rejectionReason.trim() ||
      req.body.rejectionReason.trim().length > 1000)
  ) {
    res.status(400).json({
      error: "Enter a rejection reason of 1 to 1000 characters.",
    });
    return;
  }
  const availability =
    approvalStatus === "approved"
      ? existing.availability ?? "active"
      : "paused";
  await db.collection("services").updateOne(
    { _id: existing._id },
    {
      $set: {
        approvalStatus,
        availability,
        isActive: approvalStatus === "approved" && availability === "active",
        rejectionReason:
          approvalStatus === "rejected"
            ? typeof req.body?.rejectionReason === "string"
              ? req.body.rejectionReason.trim()
              : ""
            : null,
        reviewedBy: admin.id,
        reviewedAt: new Date(),
        updatedAt: new Date(),
      },
    },
  );
  const updated = await db.collection("services").findOne({ _id: existing._id });
  res.json(serializeVendorService(updated));
});

app.delete("/api/admin/services/:serviceId", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const existing = await db.collection("services").findOne(serviceIdQuery(req.params.serviceId));
  if (!existing) {
    res.status(404).json({ error: "Service not found." });
    return;
  }
  await db.collection("services").deleteOne({ _id: existing._id });
  res.status(204).end();
});

app.get("/api/admin/transactions", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const search = String(req.query.search ?? "").trim().toLowerCase();
  const status = String(req.query.status ?? "all").trim().toLowerCase();
  const plan = String(req.query.plan ?? "all").trim().toLowerCase();
  const dateFilter = String(req.query.date ?? "all").trim();
  const startDate = String(req.query.startDate ?? "").trim();
  const endDate = String(req.query.endDate ?? "").trim();
  const page = Math.max(1, Number.parseInt(String(req.query.page ?? "1"), 10) || 1);
  const limit = Math.min(50, Math.max(1, Number.parseInt(String(req.query.limit ?? "10"), 10) || 10));

  const [transactions, users, vendorProfiles] = await Promise.all([
    db
    .collection("transactions")
    .find({})
    .sort({ createdAt: -1 })
    .toArray(),
    db.collection("user").find({ role: "vendor" }).toArray(),
    db.collection("vendorProfiles").find({}).toArray(),
  ]);

  const usersById = new Map(users.map((user) => [user._id.toString(), user]));
  const profilesByVendorId = new Map(
    vendorProfiles.map((profile) => [profile.vendorId, profile]),
  );

  const normalized = transactions.map((item) => {
    const id = item._id?.toString() ?? item.id ?? "";
    const vendorId = item.vendorId ?? null;
    const user = vendorId ? usersById.get(vendorId) : null;
    const profile = vendorId ? profilesByVendorId.get(vendorId) : null;
    return {
      id,
      vendorId,
      vendorName:
        item.vendorName ??
        profile?.businessName ??
        user?.name ??
        "Unknown vendor",
      vendorEmail: item.vendorEmail ?? user?.email ?? "",
      profileImage:
        profile?.profileImageAssetId ? assetUrl(profile.profileImageAssetId) : null,
      plan: item.plan ?? "free",
      amountBdt: Number(item.amountBdt ?? item.amount ?? 0),
      status: ["successful", "pending", "failed"].includes(item.status)
        ? item.status
        : "pending",
      paymentMethod: item.paymentMethod ?? item.method ?? "Not recorded",
      gatewayReference: item.gatewayReference ?? item.reference ?? item.transactionRef ?? "",
      completedAt: item.completedAt ?? item.paidAt ?? null,
      createdAt: item.createdAt ?? null,
    };
  });

  const now = new Date();
  const startOfToday = new Date(now);
  startOfToday.setHours(0, 0, 0, 0);

  const filtered = normalized.filter((item) => {
    const matchesSearch =
      !search ||
      item.id.toLowerCase().includes(search) ||
      item.vendorName.toLowerCase().includes(search) ||
      item.vendorEmail.toLowerCase().includes(search);
    const matchesStatus =
      status === "all" || ["successful", "pending", "failed"].includes(status)
        ? status === "all" || item.status === status
        : true;
    const matchesPlan =
      plan === "all" || ["free", "premium"].includes(plan)
        ? plan === "all" || item.plan === plan
        : true;

    let matchesDate = true;
    const created = item.createdAt ? new Date(item.createdAt) : null;
    if (created && !Number.isNaN(created.getTime())) {
      if (dateFilter === "today") {
        matchesDate = created >= startOfToday;
      } else if (dateFilter === "7days") {
        matchesDate = created >= new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
      } else if (dateFilter === "30days") {
        matchesDate = created >= new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
      } else if (dateFilter === "custom" && (startDate || endDate)) {
        const rangeStart = startDate ? new Date(`${startDate}T00:00:00.000Z`) : null;
        const rangeEnd = endDate ? new Date(`${endDate}T23:59:59.999Z`) : null;
        matchesDate =
          (!rangeStart || created >= rangeStart) &&
          (!rangeEnd || created <= rangeEnd);
      }
    } else if (["today", "7days", "30days", "custom"].includes(dateFilter)) {
      matchesDate = false;
    }

    return matchesSearch && matchesStatus && matchesPlan && matchesDate;
  });

  const successful = normalized.filter((item) => item.status === "successful");
  const pending = normalized.filter((item) => item.status === "pending");
  const failed = normalized.filter((item) => item.status === "failed");
  const revenue = successful.reduce((total, item) => total + item.amountBdt, 0);

  const revenueBuckets = (days) => {
    const buckets = [];
    const bucketCount = days <= 31 ? days : 6;
    for (let index = bucketCount - 1; index >= 0; index -= 1) {
      if (days <= 31) {
        const date = new Date(now);
        date.setHours(0, 0, 0, 0);
        date.setDate(date.getDate() - index);
        const label = date.toLocaleDateString("en-BD", {
          day: "numeric",
          month: "short",
        });
        const start = date.getTime();
        const end = start + 24 * 60 * 60 * 1000;
        const value = successful.reduce((total, item) => {
          const created = item.createdAt ? new Date(item.completedAt ?? item.createdAt).getTime() : 0;
          return created >= start && created < end ? total + item.amountBdt : total;
        }, 0);
        buckets.push({ label, revenue: value });
      } else {
        const date = new Date(now.getFullYear(), now.getMonth() - index, 1);
        const next = new Date(date.getFullYear(), date.getMonth() + 1, 1);
        const label = date.toLocaleDateString("en-BD", {
          month: "short",
          year: "2-digit",
        });
        const value = successful.reduce((total, item) => {
          const created = item.createdAt ? new Date(item.completedAt ?? item.createdAt).getTime() : 0;
          return created >= date.getTime() && created < next.getTime()
            ? total + item.amountBdt
            : total;
        }, 0);
        buckets.push({ label, revenue: value });
      }
    }
    return buckets;
  };

  const totalPages = Math.max(1, Math.ceil(filtered.length / limit));
  const currentPage = Math.min(page, totalPages);

  res.json({
    transactions: filtered.slice((currentPage - 1) * limit, currentPage * limit),
    pagination: {
      page: currentPage,
      limit,
      total: filtered.length,
      totalPages,
    },
    statistics: {
      totalTransactions: normalized.length,
      successfulPayments: successful.length,
      pendingPayments: pending.length,
      totalRevenue: revenue,
    },
    analytics: {
      statusDistribution: [
        { name: "Successful", value: successful.length },
        { name: "Pending", value: pending.length },
        { name: "Failed", value: failed.length },
      ],
      revenue: {
        last7Days: revenueBuckets(7),
        last30Days: revenueBuckets(30),
        last6Months: revenueBuckets(180),
      },
    },
  });
});

app.get("/api/admin/transactions/:transactionId", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;

  let transaction = null;
  if (ObjectId.isValid(req.params.transactionId)) {
    transaction = await db.collection("transactions").findOne({
      _id: new ObjectId(req.params.transactionId),
    });
  }
  if (!transaction) {
    transaction = await db.collection("transactions").findOne({
      id: req.params.transactionId,
    });
  }
  if (!transaction) {
    res.status(404).json({ error: "Transaction not found." });
    return;
  }

  const vendorId = transaction.vendorId ?? null;
  let vendor = null;
  let profile = null;
  if (vendorId) {
    if (ObjectId.isValid(vendorId)) {
      vendor = await db.collection("user").findOne({
        _id: new ObjectId(vendorId),
      });
    }
    profile = await db.collection("vendorProfiles").findOne({ vendorId });
  }

  res.json({
    id: transaction._id?.toString() ?? transaction.id ?? "",
    vendorId,
    vendorName:
      transaction.vendorName ??
      profile?.businessName ??
      vendor?.name ??
      "Unknown vendor",
    vendorEmail: transaction.vendorEmail ?? vendor?.email ?? "",
    profileImage:
      profile?.profileImageAssetId ? assetUrl(profile.profileImageAssetId) : null,
    plan: transaction.plan ?? "free",
    amountBdt: Number(transaction.amountBdt ?? transaction.amount ?? 0),
    status: ["successful", "pending", "failed"].includes(transaction.status)
      ? transaction.status
      : "pending",
    paymentMethod: transaction.paymentMethod ?? transaction.method ?? "Not recorded",
    gatewayReference:
      transaction.gatewayReference ??
      transaction.reference ??
      transaction.transactionRef ??
      "",
    createdAt: transaction.createdAt ?? null,
    completedAt: transaction.completedAt ?? transaction.paidAt ?? null,
  });
});

app.post(
  "/api/admin/profile/image",
  express.raw({ type: ["image/jpeg", "image/png", "image/webp"], limit: "5mb" }),
  async (req, res) => {
    const admin = await getAdmin(req, res);
    if (!admin) return;
    const contentType = req.headers["content-type"];
    if (
      !["image/jpeg", "image/png", "image/webp"].includes(contentType) ||
      !Buffer.isBuffer(req.body) ||
      req.body.length === 0 ||
      !hasValidImageSignature(req.body, contentType)
    ) {
      res.status(415).json({ error: "Upload a JPG, PNG, or WebP image." });
      return;
    }

    const result = await db.collection("adminAssets").insertOne({
      adminId: admin.id,
      contentType,
      data: req.body,
      createdAt: new Date(),
    });
    const assetId = result.insertedId.toString();
    const url = `${BETTER_AUTH_URL}/api/admin/profile/image/${assetId}`;
    await db.collection("user").updateOne(
      { _id: new ObjectId(admin.id) },
      { $set: { image: url, updatedAt: new Date() } },
    );
    res.status(201).json({ assetId, url });
  },
);

app.get("/api/admin/profile/image/:assetId", async (req, res) => {
  const id = parseBookingId(req.params.assetId);
  if (!id) {
    res.status(404).json({ error: "Image not found." });
    return;
  }
  const asset = await db.collection("adminAssets").findOne({ _id: id });
  if (!asset) {
    res.status(404).json({ error: "Image not found." });
    return;
  }
  const binary = asset.data;
  const data = Buffer.isBuffer(binary)
    ? binary
    : Buffer.from(
        binary.buffer.subarray(
          0,
          typeof binary.position === "number"
            ? binary.position
            : binary.buffer.length,
        ),
      );
  res
    .type(asset.contentType)
    .set("Cache-Control", "public, max-age=31560000, immutable")
    .send(data);
});

app.get("/api/admin/profile", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const storedAdmin = await db.collection("user").findOne({
    _id: new ObjectId(admin.id),
  });
  res.json({
    id: admin.id,
    name: storedAdmin?.name ?? admin.name,
    email: storedAdmin?.email ?? admin.email,
    image: storedAdmin?.image ?? admin.image ?? null,
    phoneNumber: storedAdmin?.phoneNumber ?? admin.phoneNumber ?? "",
    role: "admin",
    createdAt: storedAdmin?.createdAt ?? admin.createdAt ?? null,
  });
});

app.put("/api/admin/profile", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const name =
    typeof req.body?.name === "string" ? req.body.name.trim() : "";
  const phoneNumber =
    typeof req.body?.phoneNumber === "string"
      ? req.body.phoneNumber.trim()
      : "";
  const image =
    typeof req.body?.image === "string" ? req.body.image.trim() : undefined;
  if (!name || name.length > 120) {
    res.status(400).json({ error: "Enter a valid full name." });
    return;
  }
  if (phoneNumber.length > 40) {
    res.status(400).json({ error: "Enter a valid phone number." });
    return;
  }
  if (
    image !== undefined &&
    image &&
    (image.length > 2048 || !/^https?:\/\//i.test(image))
  ) {
    res.status(400).json({ error: "Enter a valid profile image URL." });
    return;
  }
  const updates = { name, phoneNumber, updatedAt: new Date() };
  if (image !== undefined) updates.image = image || null;
  await db.collection("user").updateOne(
    { _id: new ObjectId(admin.id) },
    { $set: updates },
  );
  const updated = await db.collection("user").findOne({
    _id: new ObjectId(admin.id),
  });
  res.json({
    id: admin.id,
    name: updated?.name ?? name,
    email: updated?.email ?? admin.email,
    image: updated?.image ?? null,
    phoneNumber: updated?.phoneNumber ?? phoneNumber,
    role: "admin",
    createdAt: updated?.createdAt ?? admin.createdAt ?? null,
  });
});

app.patch("/api/admin/services/:serviceId/availability", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const availability = req.body?.availability;
  if (!["active", "paused", "hidden"].includes(availability)) {
    res.status(400).json({ error: "Choose active, paused, or hidden." });
    return;
  }
  const existing = await db.collection("services").findOne(serviceIdQuery(req.params.serviceId));
  if (!existing) {
    res.status(404).json({ error: "Service not found." });
    return;
  }
  if ((existing.approvalStatus ?? "approved") !== "approved") {
    res.status(409).json({ error: "Only approved services can be published." });
    return;
  }
  await db.collection("services").updateOne(
    { _id: existing._id },
    {
      $set: {
        availability,
        isActive: availability === "active",
        updatedAt: new Date(),
      },
    },
  );
  const updated = await db.collection("services").findOne({ _id: existing._id });
  res.json(serializeVendorService(updated));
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
  const status = error.status === 413 ? 413 : 500;
  res
    .status(status)
    .json({
      error:
        status === 413
          ? "Images must be 5 MB or smaller."
          : "The request could not be completed.",
    });
});

app.listen(port, () => {
  console.log(`WedPlan Server running on port ${port}`);
});

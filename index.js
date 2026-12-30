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

  const [users, services, transactions, vendorProfiles] = await Promise.all([
    db.collection("user").find({}).toArray(),
    db.collection("services").find({}).toArray(),
    db.collection("transactions").find({}).toArray(),
    db.collection("vendorProfiles").find({}).toArray(),
  ]);
  const customers = users.filter((user) => user.role === "customer");
  const vendors = users.filter((user) => user.role === "vendor");
  const pendingServices = services.filter(
    (service) => (service.approvalStatus ?? "approved") === "pending",
  );
  const categoryCounts = {};
  for (const service of services) {
    categoryCounts[service.category] = (categoryCounts[service.category] ?? 0) + 1;
  }

  const successful = transactions.filter((item) => item.status === "successful");
  const pending = transactions.filter((item) => item.status === "pending");
  const revenue = successful.reduce(
    (total, item) => total + Number(item.amountBdt ?? item.amount ?? 0),
    0,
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
        revenue,
      },
    },
    pendingServiceApprovals: pendingServices
      .sort((a, b) => new Date(b.createdAt ?? 0) - new Date(a.createdAt ?? 0))
      .slice(0, 8)
      .map(serializeVendorService),
  });
});

app.get("/api/admin/users", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  const users = await db.collection("user").find({}).sort({ createdAt: -1 }).toArray();
  res.json(users.map((user) => ({
    id: user._id.toString(),
    name: user.name ?? "",
    email: user.email ?? "",
    image: user.image ?? null,
    role: user.role ?? "customer",
    isBlocked: user.isBlocked === true,
    createdAt: user.createdAt ?? null,
  })));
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
  const services = await db.collection("services").find({}).sort({ createdAt: -1 }).toArray();
  res.json(services.map(serializeVendorService));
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
  const transactions = await db
    .collection("transactions")
    .find({})
    .sort({ createdAt: -1 })
    .toArray();
  res.json(transactions.map((item) => ({
    id: item._id?.toString() ?? item.id ?? "",
    vendorId: item.vendorId ?? null,
    vendorName: item.vendorName ?? "",
    plan: item.plan ?? "free",
    amountBdt: Number(item.amountBdt ?? item.amount ?? 0),
    status: item.status ?? "pending",
    createdAt: item.createdAt ?? null,
  })));
});

app.get("/api/admin/profile", async (req, res) => {
  const admin = await getAdmin(req, res);
  if (!admin) return;
  res.json({
    id: admin.id,
    name: admin.name,
    email: admin.email,
    image: admin.image ?? null,
    phoneNumber: admin.phoneNumber ?? "",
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
  if (!name) {
    res.status(400).json({ error: "Enter a full name." });
    return;
  }
  await db.collection("user").updateOne(
    { _id: new ObjectId(admin.id) },
    { $set: { name, phoneNumber, updatedAt: new Date() } },
  );
  res.json({
    id: admin.id,
    name,
    email: admin.email,
    image: admin.image ?? null,
    phoneNumber,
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

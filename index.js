import express from 'express';
import cors from 'cors'
import 'dotenv/config'
import { MongoClient, ObjectId } from 'mongodb';
import { mongodbAdapter } from '@better-auth/mongo-adapter';
import { betterAuth } from 'better-auth';
import { fromNodeHeaders, toNodeHandler } from 'better-auth/node';
import { bearer } from 'better-auth/plugins/bearer';

const app = express();
const port = process.env.PORT || 5000;
const mongoUri = process.env.MONGODB_URI;
const authSecret = process.env.BETTER_AUTH_SECRET;
const clientUrl = (process.env.CLIENT_URL || 'http://localhost:3000').replace(/\/+$/, '');
const clientOrigin = new URL(clientUrl).origin;

if (!mongoUri) {
  throw new Error('MONGODB_URI is not set in the environment');
}
if (!authSecret || authSecret.length < 32) {
  throw new Error('BETTER_AUTH_SECRET must be set to the same value as the client and contain at least 32 characters');
}

app.use(cors({
  origin: [...new Set([clientOrigin, 'http://localhost:3000'])],
  credentials: true
}));

const client = new MongoClient(mongoUri);
client.on('error', error => {
  console.error('MongoDB client error:', error);
});

const database = client.db(process.env.MONGODB_DB_NAME || 'mentorlagbe');
const users = database.collection('user');
const applications = database.collection('applications');
const tuitions = database.collection('tuitions');
const savedTuitions = database.collection('savedTuitions');
const payments = database.collection('payments');

const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL,
  secret: authSecret,
  emailAndPassword: {
    enabled: true
  },
  database: mongodbAdapter(database, { client, transaction: false }),
  plugins: [bearer()],
  trustedOrigins: [...new Set([clientOrigin, 'http://localhost:3000'])],
  user: {
    additionalFields: {
      role: {
        type: 'string',
        required: false,
        defaultValue: 'student',
        input: false
      },
      phoneNumber: {
        type: 'string',
        required: false,
        input: true
      },
      bio: {
        type: 'string',
        required: false,
        input: true
      },
      plan: {
        type: 'string',
        required: false,
        defaultValue: 'free',
        input: false
      }
    }
  }
});

app.all('/api/auth/*path', toNodeHandler(auth));
app.use(express.json({ limit: '5mb' }));

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function verifyToken(req, res, next) {
  try {
    const session = await auth.api.getSession({
      headers: fromNodeHeaders(req.headers)
    });

    if (!session?.user?.email) {
      return res.status(401).json({ message: 'Authentication required' });
    }

    const user = await users.findOne(
      { email: session.user.email },
      { projection: { password: 0, passwordHash: 0 } }
    );
    if (!user || !user.email) {
      return res.status(401).json({ message: 'Invalid or expired token' });
    }

    req.user = user;
    req.authSession = session;
    return next();
  } catch (error) {
    if (error instanceof HttpError) {
      return res.status(error.status).json({ message: error.message });
    }
    return next(error);
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (req.user?.role !== role) {
      return res.status(403).json({ message: 'Forbidden' });
    }
    return next();
  };
}

const verifyStudent = requireRole('student');
const verifyTutor = requireRole('tutor');
const verifyAdmin = requireRole('admin');

function isObjectId(id) {
  return typeof id === 'string' && /^[a-f\d]{24}$/i.test(id);
}

function publicUser(user) {
  const { _id, email, name, bio, image, role } = user;
  const phoneNumber = user.phoneNumber ?? user.phone ?? '';
  return {
    _id,
    email,
    name,
    phoneNumber,
    bio,
    image,
    role,
    plan: user.plan ?? 'free'
  };
}

function stripFields(body, blockedFields) {
  return Object.fromEntries(
    Object.entries(body || {}).filter(([key]) =>
      !key.startsWith('$') && !key.includes('.') && !blockedFields.has(key)
    )
  );
}

function firstText(values, fallback = '') {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (typeof value === 'number') return String(value);
    if (Array.isArray(value) && value.length) {
      const text = value.filter(item => typeof item === 'string').join(', ').trim();
      if (text) return text;
    }
  }
  return fallback;
}

function firstFee(values) {
  for (const value of values) {
    if (typeof value === 'number' || typeof value === 'string') return value;
  }
  return null;
}

function asIsoDate(value) {
  if (!(value instanceof Date) && typeof value !== 'string') return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function toObjectId(value) {
  const id = value instanceof ObjectId ? value.toString() : value;
  return isObjectId(id) ? new ObjectId(id) : null;
}

function normalizeTuition(tuition, tutorName = 'Tutor') {
  return {
    id: String(tuition._id),
    title: firstText([tuition.title, tuition.tuitionTitle, tuition.name], 'Untitled tuition'),
    subject: firstText([tuition.subject, tuition.subjects], 'Other'),
    classLevel: firstText([
      tuition.classLevel,
      tuition.gradeLevel,
      tuition.studentClass,
      tuition.class
    ], 'Not specified'),
    mode: firstText([
      tuition.mode,
      tuition.deliveryMode,
      tuition.learningMode,
      tuition.teachingMode,
      tuition.tuitionType
    ], 'Not specified'),
    location: firstText([tuition.location, tuition.area, tuition.city], 'Location not specified'),
    tutorName,
    monthlyFee: firstFee([tuition.monthlyFee, tuition.salary, tuition.fee]),
    description: firstText([tuition.description, tuition.details], ''),
    bannerImage: firstText([
      tuition.bannerImage,
      tuition.bannerUrl,
      tuition.imageUrl,
      tuition.image,
      tuition.thumbnail
    ], ''),
    daysPerWeek: firstText([tuition.daysPerWeek, tuition.days], '')
  };
}

function tutorTuitionFilter(id, email) {
  return {
    _id: new ObjectId(id),
    $or: [{ tutorEmail: email }, { email }]
  };
}

async function stripeRequest(path, options = {}) {
  const secret = process.env.STRIPE_SECRET_KEY;
  if (!secret) {
    throw new HttpError(503, 'Stripe is not configured');
  }

  const response = await fetch(`https://api.stripe.com/v1/${path}`, {
    ...options,
    headers: {
      Authorization: `Basic ${Buffer.from(`${secret}:`).toString('base64')}`,
      ...(options.headers || {})
    }
  });
  const body = await response.text();
  let result;
  try {
    result = JSON.parse(body);
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new HttpError(502, 'Stripe returned an invalid response');
    }
    throw error;
  }
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    throw new HttpError(502, 'Stripe returned an invalid response');
  }

  if (!response.ok) {
    throw new HttpError(502, result.error?.message || 'Stripe request failed');
  }
  return result;
}

app.get('/', (req, res) => {
  res.send('Server is running');
});

app.get('/users/me', verifyToken, (req, res) => {
  return res.json(publicUser(req.user));
});

app.patch('/users/profile', verifyToken, async (req, res) => {
  const profile = stripFields(req.body, new Set([
    '_id', 'email', 'role', 'plan', 'password', 'createdAt', 'updatedAt'
  ]));
  const allowedFields = new Set(['name', 'phone', 'phoneNumber', 'bio', 'image']);
  const updates = Object.fromEntries(
    Object.entries(profile).filter(([key]) => allowedFields.has(key))
  );

  if (!Object.keys(updates).length) {
    return res.status(400).json({ message: 'At least one profile field is required' });
  }
  if (Object.values(updates).some(value => typeof value !== 'string')) {
    return res.status(400).json({ message: 'Profile fields must be strings' });
  }

  if (Object.hasOwn(updates, 'phone')) {
    updates.phoneNumber = updates.phone;
    delete updates.phone;
  }

  const user = await users.findOneAndUpdate(
    { _id: req.user._id },
    { $set: { ...updates, updatedAt: new Date() } },
    { returnDocument: 'after', projection: { password: 0, passwordHash: 0 } }
  );
  return res.json(publicUser(user));
});

app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
  const result = await users.find({}, { projection: { password: 0, passwordHash: 0 } }).toArray();
  return res.json(result.map(user => ({
    ...publicUser(user),
    id: String(user._id)
  })));
});

app.patch('/users/:id/role', verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  const { role } = req.body || {};
  if (!isObjectId(id)) {
    return res.status(400).json({ message: 'Invalid user id' });
  }
  if (!['student', 'tutor', 'admin'].includes(role)) {
    return res.status(400).json({ message: 'Invalid role' });
  }

  const result = await users.updateOne(
    { _id: new ObjectId(id) },
    { $set: { role, updatedAt: new Date() } }
  );
  if (!result.matchedCount) {
    return res.status(404).json({ message: 'User not found' });
  }
  return res.json({ message: 'User role updated' });
});

app.get('/applications/student/my', verifyToken, verifyStudent, async (req, res) => {
  const result = await applications.find({
    $or: [
      { studentEmail: req.user.email },
      { email: req.user.email },
      { studentId: req.user._id },
      { studentId: req.user._id.toString() },
      { studentId: req.authSession.user.id }
    ]
  }).sort({ appliedAt: -1, createdAt: -1 }).toArray();

  const tuitionIds = result.map(application => toObjectId(
    application.tuitionId ?? application.tuition?._id ?? application.tuition?.id
  )).filter(Boolean);
  const tuitionDocuments = tuitionIds.length
    ? await tuitions.find({ _id: { $in: tuitionIds } }).toArray()
    : [];
  const tuitionById = new Map(tuitionDocuments.map(tuition => [String(tuition._id), tuition]));
  const tutorEmails = [...new Set(tuitionDocuments
    .map(tuition => tuition.tutorEmail || tuition.email)
    .filter(email => typeof email === 'string'))];
  const tutors = tutorEmails.length
    ? await users.find({ email: { $in: tutorEmails } }, { projection: { email: 1, name: 1 } }).toArray()
    : [];
  const tutorByEmail = new Map(tutors.map(tutor => [tutor.email, tutor]));

  return res.json(result.map(application => {
    const tuitionId = application.tuitionId ?? application.tuition?._id ?? application.tuition?.id;
    const tuitionDocument = tuitionById.get(String(tuitionId));
    const tuitionSnapshot = application.tuition && typeof application.tuition === 'object'
      ? application.tuition
      : {};
    const tutorEmail = tuitionDocument?.tutorEmail || tuitionDocument?.email || application.tutorEmail;
    const tutor = tutorByEmail.get(tutorEmail);
    const normalizedTuition = tuitionDocument
      ? normalizeTuition(tuitionDocument, firstText([tutor?.name], 'Tutor'))
      : {
          id: String(tuitionId || ''),
          title: firstText([tuitionSnapshot.title, application.tuitionTitle], 'Tuition no longer available'),
          subject: firstText([tuitionSnapshot.subject, application.subject], '—'),
          classLevel: firstText([tuitionSnapshot.classLevel, application.classLevel], 'Not specified'),
          mode: firstText([tuitionSnapshot.mode, application.mode], 'Not specified'),
          location: firstText([tuitionSnapshot.location, application.location], 'Location not specified'),
          tutorName: firstText([tuitionSnapshot.tutor?.name, application.tutorName], '—'),
          monthlyFee: firstFee([tuitionSnapshot.monthlyFee, application.monthlyFee]),
          description: ''
        };

    return {
      id: String(application._id),
      tuitionId: tuitionId ? String(tuitionId) : null,
      tuition: {
        title: normalizedTuition.title,
        subject: normalizedTuition.subject,
        tutor: { name: normalizedTuition.tutorName },
        monthlyFee: normalizedTuition.monthlyFee
      },
      appliedAt: asIsoDate(application.appliedAt || application.createdAt),
      status: firstText([application.status], 'Pending')
    };
  }));
});

app.post('/applications', verifyToken, verifyStudent, async (req, res) => {
  const tuitionId = toObjectId(req.body?.tuitionId);
  if (!tuitionId) {
    return res.status(400).json({ message: 'A valid tuition id is required' });
  }

  const tuition = await tuitions.findOne({
    _id: tuitionId,
    approvalStatus: 'approved',
    isActive: { $ne: false }
  });
  if (!tuition) {
    return res.status(404).json({ message: 'This tuition is no longer available' });
  }

  const existing = await applications.findOne({
    studentEmail: req.user.email,
    tuitionId: { $in: [tuitionId, tuitionId.toString()] },
    status: { $ne: 'cancelled' }
  });
  if (existing) {
    return res.status(409).json({ message: 'You have already applied to this tuition' });
  }

  const now = new Date();
  const document = {
    studentEmail: req.user.email,
    email: req.user.email,
    tutorEmail: tuition.tutorEmail || tuition.email,
    tuitionId,
    status: 'pending',
    appliedAt: now,
    createdAt: now,
    updatedAt: now
  };
  const result = await applications.insertOne(document);
  return res.status(201).json({
    id: String(result.insertedId),
    status: document.status,
    appliedAt: now.toISOString()
  });
});

app.get('/saved-tuitions/student/my', verifyToken, verifyStudent, async (req, res) => {
  const saved = await savedTuitions.find({
    $or: [
      { studentEmail: req.user.email },
      { email: req.user.email },
      { studentId: req.user._id },
      { studentId: req.user._id.toString() },
      { studentId: req.authSession.user.id }
    ]
  }).sort({ createdAt: -1 }).toArray();
  const tuitionIds = saved.map(item => toObjectId(item.tuitionId)).filter(Boolean);
  const tuitionDocuments = tuitionIds.length
    ? await tuitions.find({ _id: { $in: tuitionIds } }).toArray()
    : [];
  const tuitionById = new Map(tuitionDocuments.map(tuition => [String(tuition._id), tuition]));
  const tutorEmails = [...new Set(tuitionDocuments
    .map(tuition => tuition.tutorEmail || tuition.email)
    .filter(email => typeof email === 'string'))];
  const tutors = tutorEmails.length
    ? await users.find({ email: { $in: tutorEmails } }, { projection: { email: 1, name: 1 } }).toArray()
    : [];
  const tutorByEmail = new Map(tutors.map(tutor => [tutor.email, tutor]));

  return res.json(saved.map(item => {
    const tuition = tuitionById.get(String(item.tuitionId));
    const tutor = tuition && tutorByEmail.get(tuition.tutorEmail || tuition.email);
    return {
      id: String(item._id),
      savedAt: asIsoDate(item.createdAt),
      tuition: tuition
        ? normalizeTuition(tuition, firstText([tutor?.name], 'Tutor'))
        : {
            id: String(item.tuitionId),
            title: 'Tuition no longer available',
            subject: '—',
            classLevel: 'Not specified',
            mode: 'Not specified',
            location: 'Location not specified',
            tutorName: '—',
            monthlyFee: null,
            description: ''
          }
    };
  }));
});

app.post('/saved-tuitions', verifyToken, verifyStudent, async (req, res) => {
  const tuitionId = toObjectId(req.body?.tuitionId);
  if (!tuitionId) {
    return res.status(400).json({ message: 'A valid tuition id is required' });
  }

  const tuition = await tuitions.findOne({
    _id: tuitionId,
    approvalStatus: 'approved',
    isActive: { $ne: false }
  }, { projection: { _id: 1 } });
  if (!tuition) {
    return res.status(404).json({ message: 'This tuition is no longer available' });
  }

  const existing = await savedTuitions.findOne({
    studentEmail: req.user.email,
    tuitionId
  });
  if (existing) {
    return res.json({ id: String(existing._id), savedAt: asIsoDate(existing.createdAt) });
  }

  if (req.user.plan !== 'pro') {
    const savedCount = await savedTuitions.countDocuments({
      $or: [
        { studentEmail: req.user.email },
        { email: req.user.email },
        { studentId: req.user._id },
        { studentId: req.user._id.toString() },
        { studentId: req.authSession.user.id }
      ]
    });
    if (savedCount >= 5) {
      return res.status(403).json({ message: 'Free students can save at most 5 tuitions' });
    }
  }

  const savedAt = new Date();
  const result = await savedTuitions.insertOne({
    studentEmail: req.user.email,
    email: req.user.email,
    tuitionId,
    createdAt: savedAt
  });
  return res.status(201).json({ id: String(result.insertedId), savedAt: savedAt.toISOString() });
});

app.delete('/saved-tuitions/:id', verifyToken, verifyStudent, async (req, res) => {
  if (!isObjectId(req.params.id)) {
    return res.status(400).json({ message: 'Invalid saved tuition id' });
  }

  const result = await savedTuitions.deleteOne({
    _id: new ObjectId(req.params.id),
    $or: [{ studentEmail: req.user.email }, { email: req.user.email }]
  });
  if (!result.deletedCount) {
    return res.status(404).json({ message: 'Saved tuition not found' });
  }
  return res.json({ message: 'Saved tuition removed' });
});

app.delete('/applications/:id', verifyToken, verifyStudent, async (req, res) => {
  const { id } = req.params;
  if (!isObjectId(id)) {
    return res.status(400).json({ message: 'Invalid application id' });
  }

  const ownerFilter = {
    _id: new ObjectId(id),
    $or: [{ studentEmail: req.user.email }, { email: req.user.email }]
  };
  const application = await applications.findOne(ownerFilter);
  if (!application) {
    return res.status(404).json({ message: 'Application not found' });
  }
  if (application.status !== 'pending') {
    return res.status(409).json({ message: 'Only pending applications can be cancelled' });
  }

  const result = await applications.deleteOne({ ...ownerFilter, status: 'pending' });
  if (!result.deletedCount) {
    return res.status(409).json({ message: 'Application can no longer be cancelled' });
  }
  return res.json({ message: 'Application cancelled' });
});

app.get('/tuitions', async (req, res) => {
  const result = await tuitions.find(
    {
      approvalStatus: 'approved',
      isActive: { $ne: false }
    },
    {
      projection: {
        title: 1,
        tuitionTitle: 1,
        name: 1,
        subject: 1,
        subjects: 1,
        classLevel: 1,
        gradeLevel: 1,
        studentClass: 1,
        class: 1,
        mode: 1,
        deliveryMode: 1,
        learningMode: 1,
        teachingMode: 1,
        tuitionType: 1,
        location: 1,
        area: 1,
        city: 1,
        monthlyFee: 1,
        salary: 1,
        fee: 1,
        description: 1,
        details: 1,
        bannerImage: 1,
        bannerUrl: 1,
        imageUrl: 1,
        image: 1,
        thumbnail: 1,
        daysPerWeek: 1,
        days: 1,
        tutorEmail: 1,
        email: 1,
        createdAt: 1
      }
    }
  ).sort({ createdAt: -1 }).limit(200).toArray();

  const tutorEmails = [...new Set(result
    .map(tuition => tuition.tutorEmail || tuition.email)
    .filter(email => typeof email === 'string'))];
  const tutors = tutorEmails.length
    ? await users.find({ email: { $in: tutorEmails } }, { projection: { email: 1, name: 1 } }).toArray()
    : [];
  const tutorByEmail = new Map(tutors.map(tutor => [tutor.email, tutor]));

  return res.json(result.map(tuition => {
    const tutor = tutorByEmail.get(tuition.tutorEmail || tuition.email);
    return normalizeTuition(tuition, firstText([tutor?.name, tuition.tutorName], 'Tutor'));
  }));
});

app.post('/tuitions', verifyToken, verifyTutor, async (req, res) => {
  const user = await users.findOne({ _id: req.user._id }, { projection: { plan: 1 } });
  if (user?.plan !== 'pro') {
    const count = await tuitions.countDocuments({
      $or: [{ tutorEmail: req.user.email }, { email: req.user.email }]
    });
    if (count >= 2) {
      return res.status(403).json({ message: 'Free tutors can create at most 2 tuition posts' });
    }
  }

  const tuition = stripFields(req.body, new Set([
    '_id', 'email', 'tutorEmail', 'approvalStatus', 'isActive', 'createdAt', 'updatedAt'
  ]));
  const now = new Date();
  const document = {
    ...tuition,
    email: req.user.email,
    tutorEmail: req.user.email,
    approvalStatus: 'pending',
    isActive: true,
    createdAt: now,
    updatedAt: now
  };
  const result = await tuitions.insertOne(document);
  return res.status(201).json({ ...document, _id: result.insertedId });
});

app.get('/tuitions/tutor/my', verifyToken, verifyTutor, async (req, res) => {
  const result = await tuitions.find({
    $or: [{ tutorEmail: req.user.email }, { email: req.user.email }]
  }).sort({ createdAt: -1 }).toArray();
  return res.json(result.map(tuition => ({
    ...normalizeTuition(tuition, firstText([req.user.name], 'Tutor')),
    approvalStatus: tuition.approvalStatus || 'pending',
    isActive: tuition.isActive !== false,
    createdAt: asIsoDate(tuition.createdAt),
    updatedAt: asIsoDate(tuition.updatedAt)
  })));
});

app.patch('/tuitions/:id', verifyToken, verifyTutor, async (req, res) => {
  const { id } = req.params;
  if (!isObjectId(id)) {
    return res.status(400).json({ message: 'Invalid tuition id' });
  }

  const updates = stripFields(req.body, new Set([
    '_id', 'email', 'tutorEmail', 'approvalStatus', 'createdAt', 'updatedAt'
  ]));
  if (!Object.keys(updates).length) {
    return res.status(400).json({ message: 'At least one tuition field is required' });
  }
  if (Object.hasOwn(updates, 'isActive') && typeof updates.isActive !== 'boolean') {
    return res.status(400).json({ message: 'isActive must be a boolean' });
  }

  const result = await tuitions.updateOne(
    tutorTuitionFilter(id, req.user.email),
    { $set: { ...updates, updatedAt: new Date() } }
  );
  if (!result.matchedCount) {
    return res.status(404).json({ message: 'Tuition not found' });
  }
  return res.json({ message: 'Tuition updated' });
});

app.delete('/tuitions/:id', verifyToken, verifyTutor, async (req, res) => {
  const { id } = req.params;
  if (!isObjectId(id)) {
    return res.status(400).json({ message: 'Invalid tuition id' });
  }

  const result = await tuitions.deleteOne(tutorTuitionFilter(id, req.user.email));
  if (!result.deletedCount) {
    return res.status(404).json({ message: 'Tuition not found' });
  }
  return res.json({ message: 'Tuition deleted' });
});

app.get('/applications/tutor/my', verifyToken, verifyTutor, async (req, res) => {
  const result = await applications.find({
    $or: [{ tutorEmail: req.user.email }, { email: req.user.email }]
  }).sort({ appliedAt: -1, createdAt: -1 }).toArray();
  const studentEmails = [...new Set(result
    .map(application => application.studentEmail || application.email)
    .filter(email => typeof email === 'string'))];
  const students = studentEmails.length
    ? await users.find({ email: { $in: studentEmails } }, {
        projection: { email: 1, name: 1, phoneNumber: 1, phone: 1 }
      }).toArray()
    : [];
  const studentByEmail = new Map(students.map(student => [student.email, student]));
  const tuitionIds = result.map(application => toObjectId(
    application.tuitionId ?? application.tuition?._id ?? application.tuition?.id
  )).filter(Boolean);
  const tuitionDocuments = tuitionIds.length
    ? await tuitions.find({ _id: { $in: tuitionIds } }).toArray()
    : [];
  const tuitionById = new Map(tuitionDocuments.map(tuition => [String(tuition._id), tuition]));

  return res.json(result.map(application => {
    const studentEmail = application.studentEmail || application.email;
    const student = studentByEmail.get(studentEmail);
    const tuitionId = application.tuitionId ?? application.tuition?._id ?? application.tuition?.id;
    const tuition = tuitionById.get(String(tuitionId));
    return {
      id: String(application._id),
      status: firstText([application.status], 'Pending'),
      appliedAt: asIsoDate(application.appliedAt || application.createdAt),
      student: {
        name: firstText([student?.name, application.studentName], 'Student'),
        email: firstText([student?.email, studentEmail], ''),
        phoneNumber: firstText([student?.phoneNumber, student?.phone, application.phoneNumber], '')
      },
      tuition: tuition
        ? normalizeTuition(tuition)
        : {
            id: String(tuitionId || ''),
            title: firstText([application.tuition?.title, application.tuitionTitle], 'Tuition no longer available'),
            subject: firstText([application.tuition?.subject, application.subject], '—'),
            classLevel: 'Not specified',
            mode: 'Not specified',
            location: 'Location not specified',
            tutorName: '—',
            monthlyFee: firstFee([application.tuition?.monthlyFee, application.monthlyFee]),
            description: ''
          }
    };
  }));
});

app.patch('/applications/:id/status', verifyToken, verifyTutor, async (req, res) => {
  const { id } = req.params;
  const { status } = req.body || {};
  if (!isObjectId(id)) {
    return res.status(400).json({ message: 'Invalid application id' });
  }
  if (!['accepted', 'rejected'].includes(status)) {
    return res.status(400).json({ message: 'Status must be accepted or rejected' });
  }

  const result = await applications.updateOne(
    { _id: new ObjectId(id), tutorEmail: req.user.email },
    { $set: { status, updatedAt: new Date() } }
  );
  if (!result.matchedCount) {
    return res.status(404).json({ message: 'Application not found' });
  }
  return res.json({ message: 'Application status updated' });
});

app.get('/tuitions/admin/all', verifyToken, verifyAdmin, async (req, res) => {
  const result = await tuitions.find({}).sort({ createdAt: -1 }).toArray();
  const tutorEmails = [...new Set(result
    .map(tuition => tuition.tutorEmail || tuition.email)
    .filter(email => typeof email === 'string'))];
  const tutors = tutorEmails.length
    ? await users.find({ email: { $in: tutorEmails } }, { projection: { email: 1, name: 1 } }).toArray()
    : [];
  const tutorByEmail = new Map(tutors.map(tutor => [tutor.email, tutor]));
  return res.json(result.map(tuition => ({
    ...normalizeTuition(
      tuition,
      firstText([tutorByEmail.get(tuition.tutorEmail || tuition.email)?.name], 'Tutor')
    ),
    approvalStatus: tuition.approvalStatus || 'pending',
    isActive: tuition.isActive !== false,
    createdAt: asIsoDate(tuition.createdAt),
    updatedAt: asIsoDate(tuition.updatedAt)
  })));
});

app.patch('/tuitions/:id/approval', verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  const { approvalStatus } = req.body || {};
  if (!isObjectId(id)) {
    return res.status(400).json({ message: 'Invalid tuition id' });
  }
  if (!['approved', 'rejected'].includes(approvalStatus)) {
    return res.status(400).json({ message: 'Approval status must be approved or rejected' });
  }

  const result = await tuitions.updateOne(
    { _id: new ObjectId(id) },
    { $set: { approvalStatus, updatedAt: new Date() } }
  );
  if (!result.matchedCount) {
    return res.status(404).json({ message: 'Tuition not found' });
  }
  return res.json({ message: 'Tuition approval updated' });
});

app.get('/payments', verifyToken, verifyAdmin, async (req, res) => {
  const result = await payments.find({}).sort({ paidAt: -1 }).toArray();
  return res.json(result.map(payment => ({
    id: String(payment._id),
    sessionId: payment.sessionId,
    email: payment.email,
    role: payment.role,
    plan: payment.plan,
    amount: payment.amount,
    currency: payment.currency,
    paidAt: asIsoDate(payment.paidAt)
  })));
});

app.get('/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
  const [totalUsers, totalTutors, pendingTuitions, approvedTuitions, revenue] = await Promise.all([
    users.countDocuments({}),
    users.countDocuments({ role: 'tutor' }),
    tuitions.countDocuments({ approvalStatus: 'pending' }),
    tuitions.countDocuments({ approvalStatus: 'approved' }),
    payments.aggregate([
      { $group: { _id: null, total: { $sum: '$amount' } } }
    ]).toArray()
  ]);

  return res.json({
    totalUsers,
    totalTutors,
    pendingTuitions,
    approvedTuitions,
    totalStripeRevenue: revenue[0]?.total || 0
  });
});

app.post('/payments/create-checkout-session', verifyToken, async (req, res) => {
  if (!['student', 'tutor'].includes(req.user.role)) {
    return res.status(403).json({ message: 'Only students and tutors can purchase Pro' });
  }

  const plan = req.user.role === 'tutor' ? 'pro_tutor' : 'pro_student';
  const amount = req.user.role === 'tutor' ? 1500 : 1000;
  const clientUrl = (process.env.CLIENT_URL || 'http://localhost:3000').replace(/\/+$/, '');
  const parameters = new URLSearchParams({
    mode: 'payment',
    customer_email: req.user.email,
    client_reference_id: req.user._id.toString(),
    success_url: `${clientUrl}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${clientUrl}/payment/cancel`,
    'line_items[0][price_data][currency]': 'usd',
    'line_items[0][price_data][unit_amount]': String(amount),
    'line_items[0][price_data][product_data][name]': req.user.role === 'tutor' ? 'Pro Tutor' : 'Pro Student',
    'line_items[0][quantity]': '1',
    'metadata[userId]': req.user._id.toString(),
    'metadata[email]': req.user.email,
    'metadata[role]': req.user.role,
    'metadata[plan]': plan
  });
  const session = await stripeRequest('checkout/sessions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: parameters
  });

  if (typeof session.id !== 'string' || typeof session.url !== 'string' || !session.url) {
    throw new HttpError(502, 'Stripe did not return a Checkout URL');
  }

  return res.status(201).json({ sessionId: session.id, url: session.url });
});

app.post('/payments/verify-session', verifyToken, async (req, res) => {
  const sessionId = req.body?.sessionId || req.body?.session_id;
  if (typeof sessionId !== 'string' || !sessionId.startsWith('cs_')) {
    return res.status(400).json({ message: 'A valid Stripe session id is required' });
  }

  const session = await stripeRequest(`checkout/sessions/${encodeURIComponent(sessionId)}`);
  const expectedPlan = req.user.role === 'tutor' ? 'pro_tutor' : 'pro_student';
  const expectedAmount = req.user.role === 'tutor' ? 1500 : 1000;
  if (
    !['student', 'tutor'].includes(req.user.role) ||
    session.status !== 'complete' ||
    session.payment_status !== 'paid' ||
    session.metadata?.userId !== req.user._id.toString() ||
    session.metadata?.email !== req.user.email ||
    session.metadata?.role !== req.user.role ||
    session.metadata?.plan !== expectedPlan ||
    session.amount_total !== expectedAmount ||
    session.currency !== 'usd'
  ) {
    return res.status(400).json({ message: 'Stripe session could not be verified for this user' });
  }

  const paidAt = session.created ? new Date(session.created * 1000) : new Date();
  await payments.updateOne(
    { sessionId: session.id },
    {
      $setOnInsert: {
        sessionId: session.id,
        userId: req.user._id,
        email: req.user.email,
        role: req.user.role,
        plan: expectedPlan,
        amount: expectedAmount / 100,
        currency: session.currency,
        paidAt
      }
    },
    { upsert: true }
  );
  await users.updateOne({ _id: req.user._id }, { $set: { plan: 'pro', updatedAt: new Date() } });

  return res.json({ verified: true, plan: 'pro' });
});

app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) {
    return next(error);
  }
  return res.status(error.status || 500).json({
    message: error.status ? error.message : 'Internal server error'
  });
});

async function startServer() {
  try {
    await client.connect();
    console.log('Connected to MongoDB');

    const server = app.listen(port, () => {
      console.log(`Server listening on port ${port}`);
    });
    server.on('error', async error => {
      console.error('Failed to start HTTP server:', error);
      try {
        await client.close();
      } catch (closeError) {
        console.error('Failed to close MongoDB client:', closeError);
      }
      process.exitCode = 1;
    });
  } catch (error) {
    console.error('Failed to connect to MongoDB:', error);
    try {
      await client.close();
    } catch (closeError) {
      console.error('Failed to close MongoDB client:', closeError);
    }
    process.exitCode = 1;
  }
}

await startServer();


export default app;

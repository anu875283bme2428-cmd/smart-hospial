CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS btree_gist;

CREATE TYPE user_role AS ENUM ('super_admin','hospital_admin','doctor','receptionist','nurse','pharmacist','lab_staff','patient');
CREATE TYPE appt_status AS ENUM ('scheduled','confirmed','checked_in','completed','cancelled','no_show');
CREATE TYPE bed_status AS ENUM ('available','occupied','maintenance');
CREATE TYPE bed_type AS ENUM ('general','private','icu','emergency');
CREATE TYPE invoice_status AS ENUM ('draft','pending','partial','paid','void');
CREATE TYPE lab_status AS ENUM ('ordered','sample_collected','processing','completed');

CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL,
  role user_role NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT true,
  failed_logins INT NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE departments (
  id SERIAL PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  floor TEXT
);

CREATE TABLE doctors (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  department_id INT REFERENCES departments(id),
  specialization TEXT NOT NULL,
  license_no TEXT UNIQUE NOT NULL,
  consultation_fee NUMERIC(10,2) NOT NULL DEFAULT 0,
  bio TEXT
);

CREATE TABLE doctor_schedules (
  id SERIAL PRIMARY KEY,
  doctor_id UUID NOT NULL REFERENCES doctors(id) ON DELETE CASCADE,
  weekday SMALLINT NOT NULL CHECK (weekday BETWEEN 0 AND 6),
  start_time TIME NOT NULL,
  end_time TIME NOT NULL,
  CHECK (end_time > start_time)
);

CREATE SEQUENCE patient_seq START 1000;
CREATE TABLE patients (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_code TEXT UNIQUE NOT NULL DEFAULT ('PT-' || to_char(now(),'YYYY') || '-' || nextval('patient_seq')),
  user_id UUID UNIQUE REFERENCES users(id) ON DELETE SET NULL,
  full_name TEXT NOT NULL,
  dob DATE NOT NULL,
  gender TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT,
  address TEXT,
  blood_group TEXT,
  emergency_contact TEXT,
  deleted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON patients (full_name);

-- Double booking is blocked by the database itself
CREATE TABLE appointments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id UUID NOT NULL REFERENCES patients(id),
  doctor_id UUID NOT NULL REFERENCES doctors(id),
  department_id INT REFERENCES departments(id),
  starts_at TIMESTAMPTZ NOT NULL,
  ends_at TIMESTAMPTZ NOT NULL,
  status appt_status NOT NULL DEFAULT 'scheduled',
  reason TEXT,
  CHECK (ends_at > starts_at),
  EXCLUDE USING gist (doctor_id WITH =, tstzrange(starts_at, ends_at) WITH &&)
    WHERE (status NOT IN ('cancelled','no_show'))
);

CREATE TABLE medical_records (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id UUID NOT NULL REFERENCES patients(id),
  doctor_id UUID REFERENCES doctors(id),
  diagnosis TEXT NOT NULL,
  clinical_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE medicines (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  batch_no TEXT NOT NULL,
  stock INT NOT NULL CHECK (stock >= 0),
  reorder_level INT NOT NULL DEFAULT 20,
  unit_price NUMERIC(10,2) NOT NULL,
  expiry_date DATE NOT NULL,
  UNIQUE (name, batch_no)
);

CREATE TABLE prescriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  record_id UUID NOT NULL REFERENCES medical_records(id) ON DELETE CASCADE,
  medicine_id INT NOT NULL REFERENCES medicines(id),
  dosage TEXT NOT NULL,
  duration_days INT NOT NULL,
  dispensed BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE lab_tests (
  id SERIAL PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  price NUMERIC(10,2) NOT NULL
);

CREATE TABLE lab_orders (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id UUID NOT NULL REFERENCES patients(id),
  test_id INT NOT NULL REFERENCES lab_tests(id),
  ordered_by UUID REFERENCES doctors(id),
  status lab_status NOT NULL DEFAULT 'ordered',
  result_text TEXT,
  report_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE beds (
  id SERIAL PRIMARY KEY,
  ward TEXT NOT NULL,
  bed_no TEXT NOT NULL,
  type bed_type NOT NULL,
  status bed_status NOT NULL DEFAULT 'available',
  daily_rate NUMERIC(10,2) NOT NULL DEFAULT 0,
  UNIQUE (ward, bed_no)
);

CREATE TABLE admissions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id UUID NOT NULL REFERENCES patients(id),
  bed_id INT NOT NULL REFERENCES beds(id),
  admitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  discharged_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX one_active_admission_per_bed ON admissions (bed_id) WHERE discharged_at IS NULL;

CREATE TABLE invoices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  invoice_no TEXT UNIQUE NOT NULL,
  patient_id UUID NOT NULL REFERENCES patients(id),
  status invoice_status NOT NULL DEFAULT 'pending',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE invoice_items (
  id SERIAL PRIMARY KEY,
  invoice_id UUID NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
  category TEXT NOT NULL CHECK (category IN ('consultation','pharmacy','lab','bed','other')),
  description TEXT NOT NULL,
  amount NUMERIC(10,2) NOT NULL CHECK (amount >= 0)
);
CREATE TABLE payments (
  id SERIAL PRIMARY KEY,
  invoice_id UUID NOT NULL REFERENCES invoices(id),
  amount NUMERIC(10,2) NOT NULL CHECK (amount > 0),
  method TEXT NOT NULL,
  paid_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_logs (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID REFERENCES users(id),
  action TEXT NOT NULL,
  entity TEXT NOT NULL,
  entity_id TEXT,
  ip TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

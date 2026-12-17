import "dotenv/config";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../src/generated/prisma/client";
import * as argon2 from "argon2";

const adapter = new PrismaPg({ connectionString: process.env.DATABASE_URL! });
const prisma = new PrismaClient({ adapter });

const ROLES = [
  { name: "REQUESTOR", description: "Employee who raises requests for funds" },
  { name: "ED", description: "Executive Director: first approver and retirement reviewer" },
  { name: "MD", description: "Managing Director: final approver above the threshold" },
  { name: "FINANCE", description: "Finance Officer: records payments and reviews retirements" },
  { name: "MANAGEMENT", description: "Management and auditors: read-only reports and audit" },
  { name: "ADMIN", description: "System Administrator: users, settings and configuration" },
];

async function main() {
  const email = process.env.SEED_ADMIN_EMAIL;
  const password = process.env.SEED_ADMIN_PASSWORD;

  if (!email || !password) {
    throw new Error("SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD must be set in .env");
  }
  if (password.length < 12) {
    throw new Error("SEED_ADMIN_PASSWORD must be at least 12 characters");
  }

  // 1. Roles
  for (const role of ROLES) {
    await prisma.role.upsert({
      where: { name: role.name },
      update: { description: role.description },
      create: role,
    });
  }

  // 2. A department and designation for the first administrator
  const department = await prisma.department.upsert({
    where: { name: "Administration" },
    update: {},
    create: { name: "Administration" },
  });
  const designation = await prisma.designation.upsert({
    where: { name: "System Administrator" },
    update: {},
    create: { name: "System Administrator" },
  });

  // 3. The employee record
  const employee = await prisma.employee.upsert({
    where: { employeeNumber: "ADMIN-001" },
    update: {},
    create: {
      employeeNumber: "ADMIN-001",
      fullName: "System Administrator",
      departmentId: department.id,
      designationId: designation.id,
    },
  });

  // 4. The login account (the password is hashed, never stored as typed)
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  const user = await prisma.user.upsert({
    where: { email },
    update: {},
    create: {
      email,
      passwordHash,
      employeeId: employee.id,
      mustChangePassword: true,
    },
  });

  // 5. Give the account the ADMIN role (once)
  const adminRole = await prisma.role.findUniqueOrThrow({ where: { name: "ADMIN" } });
  const existing = await prisma.userRole.findFirst({
    where: { userId: user.id, roleId: adminRole.id },
  });
  if (!existing) {
    await prisma.userRole.create({ data: { userId: user.id, roleId: adminRole.id } });
  }

  console.log("Seed complete: 6 roles and the first administrator account.");
}

main()
  .catch((error) => {
    console.error(error);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
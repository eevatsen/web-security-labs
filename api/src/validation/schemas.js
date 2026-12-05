import { z } from "zod";

// 1. Пошук табличних звітів за містом (GET /api/reports/search)
export const reportSearchSchema = z.object({
  city: z.string().trim().min(1).max(64).default("Київ"),
});

// 2. Пошук станцій (GET /api/stations/search) — лише рядки, невідомі поля ігноруються
export const stationSearchSchema = z.object({
  city: z.string().trim().min(1).max(64).optional(),
  name: z.string().trim().min(1).max(100).optional(),
});

// 3. Тіло входу (POST /auth/login) — забороняє об'єкти-оператори ($ne, $gt тощо)
export const loginSchema = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(256),
});

// 4. Показники телеметрії станції (фізично можливі межі датчиків якості повітря, мкг/м3):
//    PM2.5: 0..1000, PM10: 0..2000, NO2: 0..1000; зайві поля заборонені (.strict())
export const readingSchema = z
  .object({
    pm25: z.number().finite().min(0).max(1000),
    pm10: z.number().finite().min(0).max(2000),
    no2: z.number().finite().min(0).max(1000),
  })
  .strict();

// 5. Рядок імпорту зовнішніх екоданих — та сама схема показників + час ISO 8601
export const importRowSchema = readingSchema.extend({
  ts: z.string().datetime({ offset: true }),
});

// 6. Примітка оператора (PUT /api/stations/:id/note) — обов'язкове поле note (до 1000 символів)
export const noteSchema = z.object({
  note: z.string().max(1000),
});

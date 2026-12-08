import { z } from "zod";

export const threatTargetSchema = z.object({
  target: z.string().trim().min(1).max(2048),
}).strict();

export type CreateScanRequest = z.infer<typeof threatTargetSchema>;
// Model picker API client (the chat composer's per-conversation model choice, and the
// admin "Models" read-only list) -- its own small file on the same request()/CSRF/
// same-origin-cookie machinery every call in lib/api.ts already uses, same "per-feature
// client, network-only, no logic" pattern as lib/api/requests.ts and
// lib/api/inactiveAccounts.ts. Every field mirrors the backend's own Pydantic models
// exactly (id/label only -- provider/deployment details stay internal there, never added
// here).
//
// The underlying routes are dormant today: a plain 404 through the BFF in the real,
// running app. Every caller here treats a failed call as "the feature is not available
// right now" rather than a hard error -- see ModelPicker.tsx's own header comment.

import { ApiError, request, type WakeHooks } from "@/lib/api";

export interface ModelSummary {
  id: string;
  label: string;
}

export interface ConversationModelOut {
  model_id: string | null;
}

export function listModels(wake: WakeHooks = {}): Promise<ModelSummary[]> {
  return request("/models", {}, wake);
}

export function getConversationModel(
  conversationId: string,
  wake: WakeHooks = {},
): Promise<ConversationModelOut> {
  return request(`/conversations/${conversationId}/model`, {}, wake);
}

export function setConversationModel(
  conversationId: string,
  modelId: string,
  wake: WakeHooks = {},
): Promise<ConversationModelOut> {
  return request(
    `/conversations/${conversationId}/model`,
    { method: "PATCH", body: JSON.stringify({ model_id: modelId }) },
    wake,
  );
}

export { ApiError };

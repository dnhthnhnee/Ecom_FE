/**
 * Axios instance với:
 * - Request interceptor: tự động đính kèm access_token vào Authorization header
 * - Response interceptor: khi nhận 401, tự refresh rồi retry (queue-safe)
 * - Refresh fail: xóa token và redirect về /login
 */

import axios from "axios";
import { API_BASE_URL } from "./env";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
    "ngrok-skip-browser-warning": "true",
  },
});

// ── Request interceptor — gắn access_token vào mọi request ──────────────────
apiClient.interceptors.request.use((config) => {
  const token =
    typeof window !== "undefined"
      ? localStorage.getItem("access_token")
      : null;
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// ── Response interceptor — auto-refresh khi 401 ──────────────────────────────
let isRefreshing = false;
let pendingQueue: Array<{
  resolve: (value: unknown) => void;
  reject: (reason: unknown) => void;
}> = [];

function drainQueue(success: boolean, tokenOrError?: unknown) {
  pendingQueue.forEach((p) =>
    success ? p.resolve(tokenOrError) : p.reject(tokenOrError)
  );
  pendingQueue = [];
}

async function attemptRefresh(): Promise<string> {
  const refreshToken = localStorage.getItem("refresh_token");
  if (!refreshToken) throw new Error("No refresh token available");

  const { data } = await axios.post<{
    accessToken: string;
    refreshToken?: string;
    expiresIn?: number;
  }>(`${API_BASE_URL}/api/auth/refresh`, { refresh_token: refreshToken });

  localStorage.setItem("access_token", data.accessToken);
  if (data.refreshToken) {
    localStorage.setItem("refresh_token", data.refreshToken);
  }
  if (data.expiresIn) {
    const expiresAt = Date.now() + data.expiresIn * 1000;
    localStorage.setItem("access_token_expires_at", expiresAt.toString());
    localStorage.setItem("access_token_expires_in", data.expiresIn.toString());
  }
  return data.accessToken;
}

function clearAuthAndRedirect() {
  const keys = [
    "access_token",
    "id_token",
    "refresh_token",
    "access_token_expires_at",
    "access_token_expires_in",
    "user_infor",
  ];
  keys.forEach((k) => localStorage.removeItem(k));
  window.location.href = "/login";
}

apiClient.interceptors.response.use(
  (response) => response,
  async (error: import("axios").AxiosError) => {
    const original = error.config as import("axios").InternalAxiosRequestConfig & {
      _retry?: boolean;
    };

    if (error.response?.status !== 401 || original._retry) {
      return Promise.reject(error);
    }

    if (isRefreshing) {
      // Đợi refresh đang chạy, rồi retry với token mới
      return new Promise((resolve, reject) => {
        pendingQueue.push({
          resolve: (newToken) => {
            original.headers.Authorization = `Bearer ${newToken as string}`;
            original._retry = true;
            resolve(apiClient(original));
          },
          reject,
        });
      });
    }

    original._retry = true;
    isRefreshing = true;

    try {
      const newToken = await attemptRefresh();
      isRefreshing = false;
      drainQueue(true, newToken);
      original.headers.Authorization = `Bearer ${newToken}`;
      return apiClient(original);
    } catch (refreshError) {
      isRefreshing = false;
      drainQueue(false, refreshError);
      clearAuthAndRedirect();
      return Promise.reject(refreshError);
    }
  }
);

import axios from "axios";

const api = axios.create({
  baseURL: "http://127.0.0.1:8000",
  withCredentials: true,
});

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    if (
      error.response?.status === 401 &&
      error.response?.data?.detail === "Access token expired" &&
      !originalRequest._retry
    ) {
      originalRequest._retry = true;
      await api.post("/refresh");
      return api(originalRequest); // retry the original API call
    }
    return Promise.reject(error);
  }
);

export default api;

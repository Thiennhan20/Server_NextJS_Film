# Cloudflare Worker HLS Proxy (Offload Render Bandwidth)

Worker này gánh toàn bộ lưu lượng stream HLS (`.m3u8`, segment `.ts`/`.m4s`, key AES-128, phụ đề `.vtt`/`.srt`) thay cho Render, sử dụng chung chữ ký HMAC-SHA256 (`HLS_PROXY_SECRET`) để không ai có thể dùng chùa làm open proxy.

## Các bước deploy (chỉ mất ~2 phút)

1. Tạo một chuỗi secret ngẫu nhiên mạnh (hoặc lấy đúng giá trị `HLS_PROXY_SECRET` / `JWT_SECRET` đang dùng trên Render).
2. Deploy Worker lên Cloudflare:
   ```bash
   cd d:\Cursor\server-en-website\cloudflare-worker
   npx wrangler login
   npx wrangler deploy
   npx wrangler secret put HLS_PROXY_SECRET
   ```
   *(Khi được hỏi, dán đúng chuỗi `HLS_PROXY_SECRET` bạn muốn dùng.)*
3. Copy URL Worker vừa deploy (ví dụ `https://entn-hls-proxy.your-subdomain.workers.dev`) và cấu hình 2 biến môi trường trên **Render** (và `.env` local nếu muốn test):
   - `HLS_PROXY_SECRET` = `<cùng giá trị với Cloudflare Worker>`
   - `BILINGUAL_HLS_PROXY_ORIGIN` = `https://entn-hls-proxy.your-subdomain.workers.dev`
4. Kiểm tra nhanh sau khi deploy:
   - Mở `https://entn-hls-proxy.your-subdomain.workers.dev/health` → trả `{"ok":true,"service":"entn-cf-hls-proxy"}`.
   - Thử gọi `/hls-proxy?url=https://example.com` không có chữ ký → trả `403 Invalid or expired proxy signature`.


// Kiểm thử lịch âm Việt Nam và quy tắc giao diện theo mùa. Chạy: node tests/test_season.js
const assert = require("assert");
const S = require("../web/frontend/js/season.js");

const lunar = (d, m, y) => { const L = S.solarToLunar(d, m, y); return `${L.day}/${L.month}/${L.year}${L.leap ? " nhuận" : ""}`; };

// Ngày đã biết chắc theo lịch Việt Nam
assert.strictEqual(lunar(10, 2, 2024), "1/1/2024");          // Tết Giáp Thìn
assert.strictEqual(lunar(29, 1, 2025), "1/1/2025");          // Tết Ất Tỵ
assert.strictEqual(lunar(17, 2, 2026), "1/1/2026");          // Tết Bính Ngọ
assert.strictEqual(lunar(6, 2, 2027), "1/1/2027");           // Tết Đinh Mùi
assert.strictEqual(lunar(17, 2, 2007), "1/1/2007");          // VN 17/2 (Trung Quốc 18/2, UTC+8)
assert.strictEqual(lunar(7, 4, 2025), "10/3/2025");          // Giỗ Tổ Hùng Vương 2025
assert.strictEqual(lunar(6, 10, 2025), "15/8/2025");         // Trung Thu 2025
assert.strictEqual(lunar(22, 3, 2023), "1/2/2023 nhuận");    // tháng 2 nhuận năm Quý Mão
assert.strictEqual(lunar(13, 12, 2026), "5/11/2026");          // đối chiếu Intl: tháng 11 âm bắt đầu 9/12/2026
assert.strictEqual(S.canChi(2026), "Bính Ngọ");
assert.strictEqual(S.canChi(2024), "Giáp Thìn");

// Mùng 1 Tết Việt Nam các năm 2020-2029
for (const [d, m, y] of [[25, 1, 2020], [12, 2, 2021], [1, 2, 2022], [22, 1, 2023], [10, 2, 2024],
                         [29, 1, 2025], [17, 2, 2026], [6, 2, 2027], [26, 1, 2028], [13, 2, 2029]]) {
  assert.strictEqual(lunar(d, m, y), `1/1/${y}`, `Tết ${y}`);
}

// Liền mạch 1900-2100: ngày kế tiếp là ngày âm kế tiếp hoặc mùng 1 tháng sau; mỗi năm âm có đúng một mùng 1 Tết
const at = t => { const d = new Date(t); return S.solarToLunar(d.getUTCDate(), d.getUTCMonth() + 1, d.getUTCFullYear()); };
const tetCount = {};
let prev = at(Date.UTC(1900, 0, 1)), days = 0;
for (let t = Date.UTC(1900, 0, 2); t <= Date.UTC(2100, 11, 31); t += 864e5) {
  const L = at(t);
  days++;
  assert.ok(L.day >= 1 && L.day <= 30 && L.month >= 1 && L.month <= 12, `ngày âm sai ${JSON.stringify(L)} @ ${new Date(t).toISOString()}`);
  if (L.day === 1) assert.ok(prev.day === 29 || prev.day === 30, `tháng âm dài bất thường @ ${new Date(t).toISOString()}`);
  else assert.ok(L.day === prev.day + 1 && L.month === prev.month, `nhảy ngày @ ${new Date(t).toISOString()}`);
  if (L.day === 1 && L.month === 1 && !L.leap) tetCount[L.year] = (tetCount[L.year] || 0) + 1;
  prev = L;
}
assert.ok(Object.values(tetCount).every(n => n === 1), "có năm âm không đúng một ngày Tết");

// Đối chiếu Intl (lịch Trung Quốc, UTC+8) 2000-2050: chạy thuật toán với UTC+8 thì khớp, trừ 4 tháng ICU tính sai do trăng mới
// sát nửa đêm (08/2012, 11/2018, 02/2027, 02/2030; ví dụ Intl cho Tết TQ 2027 là 7/2, thực tế 6/2)
const fmt = new Intl.DateTimeFormat("en-US-u-ca-chinese", { timeZone: "UTC", month: "numeric", day: "numeric" });
let cn8 = 0;
for (let t = Date.UTC(2000, 0, 1); t <= Date.UTC(2050, 11, 31); t += 864e5) {
  const d = new Date(t);
  const p = Object.fromEntries(fmt.formatToParts(d).map(x => [x.type, x.value]));
  const L8 = S.solarToLunar(d.getUTCDate(), d.getUTCMonth() + 1, d.getUTCFullYear(), 8);
  if (Number(p.day) !== L8.day || parseInt(p.month, 10) !== L8.month) cn8++;
}
assert.ok(cn8 <= 120, `UTC+8 lệch Intl ${cn8} ngày (quá 4 tháng đã biết)`);
const mismatch = cn8;

// Quy tắc dịp lễ
const key = (d, m, y) => (S.seasonFor(new Date(y, m - 1, d)) || {}).key || null;
assert.strictEqual(key(13, 12, 2026), null);
assert.strictEqual(key(24, 12, 2026), "noel");
assert.strictEqual(key(31, 12, 2026), "newyear");
assert.strictEqual(key(1, 1, 2027), "newyear");
assert.strictEqual(key(17, 2, 2026), "tet");                 // mùng 1 Tết
assert.strictEqual(key(10, 2, 2026), "tet");                 // 23 tháng Chạp
assert.strictEqual(key(24, 2, 2026), null);                  // mùng 8 Tết đã hết
assert.strictEqual(key(30, 4, 2026), "national");
assert.strictEqual(key(1, 5, 2026), "national");
assert.strictEqual(key(2, 9, 2026), "national");
assert.strictEqual(key(7, 4, 2025), "national");             // Giỗ Tổ
assert.strictEqual(key(6, 10, 2025), "trungthu");
// Mỗi dịp 14 ngày: 7 ngày trước, ngày lễ, 6 ngày sau
assert.strictEqual(key(17, 12, 2026), null);
assert.strictEqual(key(18, 12, 2026), "noel");
assert.strictEqual(key(28, 12, 2026), "noel");               // gần Noel hơn Tết Dương lịch
assert.strictEqual(key(29, 12, 2026), "newyear");
assert.strictEqual(key(7, 1, 2027), "newyear");
assert.strictEqual(key(8, 1, 2027), null);
assert.strictEqual(key(26, 8, 2026), "national");
assert.strictEqual(key(8, 9, 2026), "national");
assert.strictEqual(key(9, 9, 2026), null);
assert.strictEqual(key(28, 2, 2026), null);
assert.strictEqual(key(1, 3, 2026), "women");                // 8/3
assert.strictEqual(key(14, 3, 2026), "women");
assert.strictEqual(key(15, 3, 2026), null);
assert.strictEqual(key(12, 10, 2026), null);
assert.strictEqual(key(13, 10, 2026), "women");              // 20/10
assert.strictEqual(key(25, 10, 2026), "women");              // gần 20/10 hơn Halloween
assert.strictEqual(key(26, 10, 2026), "halloween");
assert.strictEqual(key(31, 10, 2026), "halloween");
assert.strictEqual(key(12, 11, 2026), null);
assert.strictEqual(key(13, 11, 2026), "teacher");            // 20/11
assert.strictEqual(key(26, 11, 2026), "teacher");
assert.strictEqual(key(27, 11, 2026), null);
assert.strictEqual(S.seasonFor(new Date(2026, 2, 8)).greeting, "Chúc mừng ngày Quốc tế Phụ nữ 8/3");
assert.strictEqual(S.seasonFor(new Date(2026, 9, 20)).greeting, "Chúc mừng ngày Phụ nữ Việt Nam 20/10");
assert.strictEqual(key(6, 11, 2026), "halloween");
assert.strictEqual(key(7, 11, 2026), null);
assert.strictEqual(S.previewFor("halloween"), "Happy Halloween");
let qk = 0;
for (let i = -20; i <= 20; i++) {
  const s = S.seasonFor(new Date(2026, 8, 2 + i));
  if (s && s.greeting === "Mừng Quốc khánh 2/9") qk++;
}
assert.strictEqual(qk, 14);
assert.strictEqual(S.seasonFor(new Date(2026, 1, 10)).greeting, "Chúc mừng năm mới, Xuân Bính Ngọ 2026");
assert.strictEqual(S.previewFor("tet", new Date(2026, 11, 13)), "Chúc mừng năm mới, Xuân Đinh Mùi 2027");
assert.strictEqual(S.previewFor("newyear", new Date(2026, 11, 13)), "Chúc mừng năm mới 2027");
assert.strictEqual(S.previewFor("khong-co"), null);

console.log(`OK: mốc Tết 2020-2029 đúng; ${days} ngày 1900-2100 liền mạch; UTC+8 lệch Intl ${mismatch} ngày (4 tháng ICU sai); quy tắc dịp lễ đúng`);

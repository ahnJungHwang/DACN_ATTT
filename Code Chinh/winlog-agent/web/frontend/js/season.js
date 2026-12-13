/**
 * Giao diện theo mùa dùng lịch Việt Nam (dương lịch + âm lịch).
 * Đổi âm lịch: thuật toán của Hồ Ngọc Đức, múi giờ UTC+7 (lịch Việt Nam), không dùng lịch Trung Quốc UTC+8
 * vì hai lịch thỉnh thoảng lệch nhau một ngày (ví dụ Tết 2007: VN 17/2, TQ 18/2).
 */
(function (root) {
  const INT = Math.floor;

  function jdFromDate(dd, mm, yy) {
    const a = INT((14 - mm) / 12), y = yy + 4800 - a, m = mm + 12 * a - 3;
    let jd = dd + INT((153 * m + 2) / 5) + 365 * y + INT(y / 4) - INT(y / 100) + INT(y / 400) - 32045;
    if (jd < 2299161) jd = dd + INT((153 * m + 2) / 5) + 365 * y + INT(y / 4) - 32083;
    return jd;
  }

  function newMoon(k) {
    const T = k / 1236.85, T2 = T * T, T3 = T2 * T, dr = Math.PI / 180;
    let jd1 = 2415020.75933 + 29.53058868 * k + 0.0001178 * T2 - 0.000000155 * T3;
    jd1 += 0.00033 * Math.sin((166.56 + 132.87 * T - 0.009173 * T2) * dr);
    const M = 359.2242 + 29.10535608 * k - 0.0000333 * T2 - 0.00000347 * T3;
    const Mpr = 306.0253 + 385.81691806 * k + 0.0107306 * T2 + 0.00001236 * T3;
    const F = 21.2964 + 390.67050646 * k - 0.0016528 * T2 - 0.00000239 * T3;
    let C1 = (0.1734 - 0.000393 * T) * Math.sin(M * dr) + 0.0021 * Math.sin(2 * dr * M);
    C1 = C1 - 0.4068 * Math.sin(Mpr * dr) + 0.0161 * Math.sin(dr * 2 * Mpr);
    C1 = C1 - 0.0004 * Math.sin(dr * 3 * Mpr);
    C1 = C1 + 0.0104 * Math.sin(dr * 2 * F) - 0.0051 * Math.sin(dr * (M + Mpr));
    C1 = C1 - 0.0074 * Math.sin(dr * (M - Mpr)) + 0.0004 * Math.sin(dr * (2 * F + M));
    C1 = C1 - 0.0004 * Math.sin(dr * (2 * F - M)) - 0.0006 * Math.sin(dr * (2 * F + Mpr));
    C1 = C1 + 0.0010 * Math.sin(dr * (2 * F - Mpr)) + 0.0005 * Math.sin(dr * (2 * Mpr + M));
    const deltat = T < -11
      ? 0.001 + 0.000839 * T + 0.0002261 * T2 - 0.00000845 * T3 - 0.000000081 * T * T3
      : -0.000278 + 0.000265 * T + 0.000262 * T2;
    return jd1 + C1 - deltat;
  }

  const newMoonDay = (k, tz) => INT(newMoon(k) + 0.5 + tz / 24);

  function sunLongitudeSector(dayNumber, tz) {  // kinh độ mặt trời, chia 12 cung (0..11)
    const jdn = dayNumber - 0.5 - tz / 24;
    const T = (jdn - 2451545.0) / 36525, T2 = T * T, dr = Math.PI / 180;
    const M = 357.52910 + 35999.05030 * T - 0.0001559 * T2 - 0.00000048 * T * T2;
    const L0 = 280.46645 + 36000.76983 * T + 0.0003032 * T2;
    let DL = (1.914600 - 0.004817 * T - 0.000014 * T2) * Math.sin(dr * M);
    DL += (0.019993 - 0.000101 * T) * Math.sin(dr * 2 * M) + 0.000290 * Math.sin(dr * 3 * M);
    let L = (L0 + DL) * dr;
    L = L - Math.PI * 2 * INT(L / (Math.PI * 2));
    return INT(L / Math.PI * 6);
  }

  function lunarMonth11(yy, tz) {
    const k = INT((jdFromDate(31, 12, yy) - 2415021) / 29.530588853);
    const nm = newMoonDay(k, tz);
    return sunLongitudeSector(nm, tz) >= 9 ? newMoonDay(k - 1, tz) : nm;
  }

  function leapMonthOffset(a11, tz) {
    const k = INT((a11 - 2415021.076998695) / 29.530588853 + 0.5);
    let last, i = 1, arc = sunLongitudeSector(newMoonDay(k + i, tz), tz);
    do { last = arc; i++; arc = sunLongitudeSector(newMoonDay(k + i, tz), tz); } while (arc !== last && i < 14);
    return i - 1;
  }

  /** Dương lịch -> âm lịch: { day, month, year, leap } (leap = tháng nhuận). tz = 7 là lịch Việt Nam. */
  function solarToLunar(dd, mm, yy, tz = 7) {
    const dayNumber = jdFromDate(dd, mm, yy);
    // ước lượng tháng có thể vượt lên 1 khi trăng mới sát nửa đêm (code gốc chỉ lùi 1 lần, ra "mùng 0") -> lùi tới khi đúng
    let j = INT((dayNumber - 2415021.076998695) / 29.530588853) + 1;
    let monthStart = newMoonDay(j, tz);
    while (monthStart > dayNumber) monthStart = newMoonDay(--j, tz);
    let a11 = lunarMonth11(yy, tz), b11 = a11, year;
    if (a11 >= monthStart) { year = yy; a11 = lunarMonth11(yy - 1, tz); }
    else { year = yy + 1; b11 = lunarMonth11(yy + 1, tz); }
    const day = dayNumber - monthStart + 1;
    const diff = INT((monthStart - a11) / 29);
    let leap = false, month = diff + 11;
    if (b11 - a11 > 365) {
      const leapDiff = leapMonthOffset(a11, tz);
      if (diff >= leapDiff) { month = diff + 10; leap = diff === leapDiff; }
    }
    if (month > 12) month -= 12;
    if (month >= 11 && diff < 4) year -= 1;
    return { day, month, year, leap };
  }

  const CAN = ["Canh", "Tân", "Nhâm", "Quý", "Giáp", "Ất", "Bính", "Đinh", "Mậu", "Kỷ"];
  const CHI = ["Thân", "Dậu", "Tuất", "Hợi", "Tý", "Sửu", "Dần", "Mão", "Thìn", "Tỵ", "Ngọ", "Mùi"];
  const canChi = y => `${CAN[y % 10]} ${CHI[y % 12]}`;

  /** Ngày lễ rơi đúng vào ngày `date` hoặc null. Âm lịch không tính tháng nhuận. */
  function holidayOn(date) {
    const d = date.getDate(), m = date.getMonth() + 1, y = date.getFullYear();
    const L = solarToLunar(d, m, y);
    const al = (mon, day) => !L.leap && L.month === mon && L.day === day;
    if (al(1, 1)) return { key: "tet", greeting: `Chúc mừng năm mới, Xuân ${canChi(L.year)} ${L.year}` };
    if (al(3, 10)) return { key: "national", greeting: "Giỗ Tổ Hùng Vương, mùng 10 tháng 3 âm lịch" };
    if (al(8, 15)) return { key: "trungthu", greeting: "Trung Thu đoàn viên" };
    if (m === 3 && d === 8) return { key: "women", greeting: "Chúc mừng ngày Quốc tế Phụ nữ 8/3" };
    if (m === 10 && d === 20) return { key: "women", greeting: "Chúc mừng ngày Phụ nữ Việt Nam 20/10" };
    if (m === 11 && d === 20) return { key: "teacher", greeting: "Tri ân ngày Nhà giáo Việt Nam 20/11" };
    if (m === 10 && d === 31) return { key: "halloween", greeting: "Happy Halloween" };
    if (m === 12 && d === 25) return { key: "noel", greeting: "Giáng Sinh an lành" };
    if (m === 1 && d === 1) return { key: "newyear", greeting: `Chúc mừng năm mới ${y}` };
    if (m === 4 && d === 30) return { key: "national", greeting: "Mừng ngày Giải phóng miền Nam, thống nhất đất nước 30/4" };
    if (m === 5 && d === 1) return { key: "national", greeting: "Mừng ngày Quốc tế Lao động 1/5" };
    if (m === 9 && d === 2) return { key: "national", greeting: "Mừng Quốc khánh 2/9" };
    return null;
  }

  // Mỗi dịp lễ kéo dài 14 ngày: 7 ngày trước, ngày lễ, 6 ngày sau. Tức là ngày lễ H thỏa date-6 <= H <= date+7.
  // Hai dịp chồng nhau (Noel 25/12 và Tết Dương lịch 1/1 chỉ cách 7 ngày) thì lấy dịp gần hơn; cách đều thì lấy dịp sắp tới.
  const OFFSETS = [0, 1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6, 7];

  /** Giao diện lễ cho một ngày (giờ máy người xem) hoặc null. */
  function seasonFor(date) {
    for (const off of OFFSETS) {
      const h = holidayOn(new Date(date.getFullYear(), date.getMonth(), date.getDate() + off));
      if (h) return h;
    }
    return null;
  }

  /** Lời chúc khi người dùng chọn "xem thử" một giao diện ngoài dịp lễ; null nếu không có giao diện đó */
  function previewFor(key, date = new Date()) {
    const L = solarToLunar(date.getDate(), date.getMonth() + 1, date.getFullYear());
    const tetYear = L.month === 1 && L.day <= 7 && !L.leap ? L.year : L.year + 1;  // Tết đang diễn ra hoặc Tết sắp tới
    return {
      noel: "Giáng Sinh an lành",
      newyear: `Chúc mừng năm mới ${date.getMonth() === 11 ? date.getFullYear() + 1 : date.getFullYear()}`,
      tet: `Chúc mừng năm mới, Xuân ${canChi(tetYear)} ${tetYear}`,
      national: "Mừng Quốc khánh 2/9",
      trungthu: "Trung Thu đoàn viên",
      halloween: "Happy Halloween",
      women: "Chúc mừng ngày Phụ nữ Việt Nam 20/10",
      teacher: "Tri ân ngày Nhà giáo Việt Nam 20/11",
    }[key] || null;
  }

  const api = { solarToLunar, canChi, seasonFor, previewFor };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.WinLogSeason = api;
})(this);

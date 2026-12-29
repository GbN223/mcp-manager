// Vietnam personal data protection: Law 91/2025/QH15 and Decree 356/2025/ND-CP (art. 3 basic data, art. 4 sensitive
// data). Column rules work on the words of a name, so HoTenKhachHang, ho_ten_khach_hang and "Họ tên khách hàng" read
// the same; value patterns find Vietnamese identifiers and names inside free text.

/** "SoCCCD", "so_cccd", "Số CCCD" -> "so cccd". */
export const columnWords = (name) => String(name).normalize('NFD').replace(/\p{M}/gu, '').replace(/đ/g, 'd').replace(/Đ/g, 'D')
  .replace(/([a-z])([A-Z])/g, '$1 $2').replace(/([A-Z])([A-Z][a-z])/g, '$1 $2').replace(/([a-zA-Z])(\d)/g, '$1 $2')
  .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join(' ');

const rule = (kind, source) => [kind, new RegExp(`\\b(?:${source})\\b`)];
const identifier = (kind, source, endings) => [kind, new RegExp(`\\b(?<!\\bloai )(?:${source})${endings ? `(?: (?:${endings}))?` : ''}(?: \\d+)?$`)];

export const BIRTH_WORDS = /\b(?:ngay ?sinh|nam ?sinh|sinh ngay|birth ?year|yob|ngay (?:mat|chet|tu vong)|death date|date of death)\b/;

/** Names that say what they hold although they end like a key or metadata (NationalID, MaritalStatus, religion_code). */
export const IDENTIFIER_RULES = [
  identifier('idno', 'cccd|cmnd|can cuoc(?: cong dan)?|so dinh danh(?: ca nhan)?|ho chieu|gplx|giay phep lai xe|bang lai(?: xe)?|ma so thue|mst|bhxh|bhyt|bao hiem (?:xa hoi|y te)|passport|drivers? licen[cs]e|(?:national|citizen|personal) (?:id|identity|identification)|identity (?:card|no|number)|tax (?:id|identification|payer|file)|social (?:security|insurance)|health insurance', 'id|code|no|number|num'),
  // A lookup key (MaritalStatusId, ReligionId) stays; its code or text says which one.
  identifier('sensitive', 'ethnic(?:ity)?|religion|dan toc|ton giao|blood (?:type|group)|nhom mau|(?:health|medical) status|tinh trang suc khoe|face ?id|finger ?print', 'code'),
  identifier('pii', 'marital status|tinh trang hon nhan'),
  identifier('idno', 'medicare|tfn|ird|nhi', 'id|no|number|num'),
  // Listed here because `Postcode` ends like a code and `BankAccount` once read as a count.
  identifier('bank', 'bank (?:account|acc|acct)|so ?tk', 'no|number|num'),
  identifier('address', 'suburb|post ?code|postal code|zip ?code', 'name'),
];

/** Checked after keys and metadata were left out; the first match wins. */
export const WORD_RULES = [
  rule('secret', 'mat ?khau|ma pin|otp'),
  rule('sensitive', [
    // ethnicity, belief, politics, sex life, health, biometrics, crime (art. 4 a-g)
    'ethnic(?:ity)?|race|dan toc|religio(?:n|us)|ton giao|tin nguong|political|chinh tri|dang vien|sexual|tinh duc',
    'health (?:condition|record|info|information|note|history)|medical|diagnos\\w*|disease|illness|disabilit\\w*|blood (?:type|group)|allerg\\w*',
    'suc khoe|benh (?:an|ly)|chan doan|tien su benh|nhom mau|khuyet tat|biometric\\w*|finger ?print|iris|van tay|sinh trac|khuon mat',
    'criminal|conviction|tien an|pham toi|ly lich tu phap',
    // location (art. 4 h) and finance (art. 4 k)
    'latitude|longitude|lat|lng|gps|geo ?location|toa ?do|kinh do|vi do',
    'salary|income|wage|credit (?:score|limit|rating)|(?:muc|tien) ?luong|^luong|luong (?:co ban|thang|thuc (?:linh|nhan|te)|gross|net|bh\\w*)|thu ?nhap|diem tin dung|so du tai khoan|account balance',
  ].join('|')),
  rule('bank', 'so ?tai ?khoan|stk|tai khoan ngan hang|bank (?:account|acc|acct)'),
  rule('card', 'so the(?: (?:ngan hang|tin dung|atm))?'),
  rule('plate', 'bien ?so(?: xe)?|bien kiem soat|bks|(?:license|number|registration) plate|plate (?:no|number)|rego'),
  rule('vin', 'so ?khung|so may|chassis|engine (?:no|number)'),
  rule('email', 'thu dien tu'),
  rule('phone', 'sdt|so dt|(?:so )?dien ?thoai|di ?dong|dtdd'),
  rule('idno', 'cccd|cmnd|can cuoc|chung minh (?:nhan dan|thu)|so dinh danh|ho chieu|gplx|giay phep lai xe|bang lai|ma so thue|mst|bhxh|bhyt|bao hiem (?:xa hoi|y te)|passport|citizen|national ?id'),
  rule('name', [
    'ho (?:va )?ten|hoten|ho ?(?:dem|lot)|ten (?:dem|lot|goi khac)',
    'ten ?(?:khach(?! san)(?: ?hang)?|kh|nhan ?vien|nv|chu (?:xe|so huu|the)|lai xe|tai xe|benh nhan|nguoi(?: \\w+)*)',
    'ten (?:cha|me|bo|vo|chong|con)$|(?:spouse|father|mother|child|next of kin|emergency contact) name|full ?name|surname',
    'nguoi (?:lien he|than|dai dien|nhan|gui|mua|phu trach)',
  ].join('|')),
  rule('address', 'dia ?chi|noi ?sinh|noi (?:dang ky )?(?:khai sinh|thuong tru|tam tru)|noi o|thuong ?tru|tam ?tru|que ?quan|nguyen quan|ho khau|hktt|birth ?place|place of birth|home ?town'),
  rule('name', '(?:cust|client|member) ?name'),
  // A whole word, so BusinessName, ClassName and AddressNo (…ss|N…) are not social security numbers.
  rule('idno', 'ssn\\w*|\\w*ssn|social security \\w+'),
  rule('phone', 'mob(?: (?:no|num|number))?$'),
  rule('account', 'user ?name|ten dang nhap|tai khoan dang nhap|zalo|facebook'),
  rule('pii', 'gioi ?tinh|gender|sex|quoc ?tich|nationality|hon nhan|marital|spouse|nguoi than|avatar|selfie|portrait|anh (?:the|chan dung|dai dien|cccd|cmnd|can cuoc)|(?:id card|passport|face) (?:image|photo|scan|picture)'),
];

// ---------- free text ----------
const START = '(?<![\\p{L}\\p{N}_])';
const END = '(?![\\p{L}\\p{N}_])';
/** A value that only its label identifies. The lookahead keeps the label search to positions a value can start at. */
const after = (kind, labels, first, value) => [kind, new RegExp(`${START}(?=${first})(?<=${START}(?:${labels})[^\\n\\d]{0,20})${value}${END}`, 'giu')];

const SURNAMES = 'Nguyễn|Trần|Lê|Phạm|Hoàng|Huỳnh|Phan|Vũ|Võ|Đặng|Bùi|Đỗ|Hồ|Ngô|Dương|Lý|Đinh|Đoàn|Trịnh|Trương|Lâm|Phùng|Đào|Lương|Mai|Tô|Hà|Cao|Châu|Tạ|Thái|Quách|Vương|Nguyen|Tran|Le|Pham|Hoang|Huynh|Vu|Vo|Dang|Bui|Do|Ho|Ngo|Duong|Ly|Dinh|Doan|Trinh|Truong';
const HONORIFICS = '[Aa]nh|[Cc]hị|[Ôô]ng|[Bb]à|[Cc]ô|[Cc]hú|[Kk]hách(?: [Hh]àng)?|KH|[Bb]ệnh nhân|[Nn]hân viên|Mr|Ms|Mrs';
const STREET = '(?<!(?:[Đđ]ường|[Pp]hố|[Qq]uận|[Pp]hường|[Tt]rường|[Cc]ầu) )'; // named after people

/** [kind, pattern], applied in this order. */
export const TEXT_PATTERNS = [
  after('idno', 'cmnd|cmt|cccd|chứng minh(?: nhân dân| thư)?|chung minh(?: nhan dan| thu)?|căn cước|can cuoc|số định danh|so dinh danh', '\\d', '\\d{9}(?:\\d{3})?'),
  after('idno', 'hộ chiếu|ho chieu|passport', '[A-Z]\\d', '[A-Z]\\d{7,8}'),
  after('idno', 'mst|mã số thuế|ma so thue', '\\d', '\\d{10}(?:-\\d{3})?'),
  after('idno', 'bhxh|bhyt|bảo hiểm (?:xã hội|y tế)|bao hiem (?:xa hoi|y te)', '\\d', '\\d{10}'),
  after('bank', 'stk|số tài khoản|so tai khoan|số tk|so tk|tk ngân hàng|account (?:no|number)', '\\d', '\\d(?:[ .-]?\\d){5,18}'),
  after('dob', 'sinh ngày|sinh ngay|ngày sinh|ngay sinh|dob|date of birth', '\\d', '(?:\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{4}|\\d{4}-\\d\\d-\\d\\d)'),
  // citizen ID: 12 digits starting with a province code (001-096); health insurance card; number plates
  ['idno', /(?<![\p{L}\p{N}_-])(?<!\d\.)0(?:0[1-9]|[1-8]\d|9[0-6])\d{9}(?![\p{L}\p{N}_])/gu],
  ['idno', /(?<![\p{L}\p{N}_])[A-Z]{2}[1-5](?:[ -]?\d){12}(?![\p{L}\p{N}_])/gu],
  ['plate', /(?<![\p{L}\p{N}_-])[1-9]\d(?:-?(?:[A-HK-NPSTUVXYZ]\d?|LD|DA|KT|NG|NN|QT)[- ]?\d{3}\.\d{2}|[A-HK-NPSTUVXYZ]\d?-\d{5})(?![\p{L}\p{N}_])/gu],
  ['name', new RegExp(`${START}${STREET}(?:${SURNAMES}) +(?:Văn|Thị|Van|Thi)(?: +\\p{Lu}\\p{Ll}*){1,3}${END}`, 'gu')],
  ['name', new RegExp(`${START}(?:${SURNAMES.toUpperCase()}) +(?:VĂN|THỊ|VAN|THI)(?: +\\p{Lu}+){1,3}${END}`, 'gu')],
  ['name', new RegExp(`${START}(?=\\p{Lu})(?<=${START}(?:${HONORIFICS})\\.?:? +)(?:${SURNAMES})(?: +\\p{Lu}\\p{Ll}*){1,4}${END}`, 'gu')],
];

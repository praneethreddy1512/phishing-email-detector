import { finding } from '../finding.js';

const EXECUTABLE = ['exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'msi', 'msix', 'jar', 'ps1', 'lnk', 'cpl', 'reg', 'dll', 'appx', 'apk'];
const HTML = ['html', 'htm', 'shtml', 'xhtml', 'svg', 'mht'];
const DISK_IMAGE = ['iso', 'img', 'vhd', 'vhdx'];
const MACRO = ['docm', 'xlsm', 'pptm', 'xlam', 'dotm', 'xlsb', 'potm'];
const ARCHIVE = ['zip', 'rar', '7z', 'ace', 'gz', 'tar', 'cab', 'arj'];
const DOC_LIKE = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'txt', 'csv'];

export const AttachmentRiskAnalyzer = {
  key: 'attachments',
  label: 'Attachment analysis',

  analyze(ctx) {
    const out = [];
    const atts = ctx.email.attachments;
    const facts = (ctx.facts.attachments = { any: atts.length > 0, dangerous: false });

    for (const a of atts) {
      const name = a.filename.toLowerCase().trim();
      const parts = name.split('.');
      const ext = parts.length > 1 ? parts.pop() : '';
      const prev = parts.length > 1 ? parts[parts.length - 1] : '';
      const dangerousExt = [...EXECUTABLE, ...HTML, ...DISK_IMAGE, ...ARCHIVE].includes(ext);

      if (DOC_LIKE.includes(prev) && dangerousExt) {
        out.push(finding('att-double-ext', 'Attachment disguises its real file type', `"${a.filename}" looks like a .${prev} but is really a .${ext} file.`, { evidence: [a.filename] }));
      } else if (EXECUTABLE.includes(ext)) {
        out.push(finding('att-executable', 'Executable / script attachment', `"${a.filename}" can run code on your computer.`, { evidence: [a.filename] }));
      } else if (HTML.includes(ext)) {
        out.push(finding('att-html', 'HTML attachment', `"${a.filename}" can open a fake login page locally, bypassing link scanners.`, { evidence: [a.filename] }));
      } else if (DISK_IMAGE.includes(ext)) {
        out.push(finding('att-disk-image', 'Disk-image attachment', `"${a.filename}" (.${ext}) is used to smuggle malware past security warnings.`, { evidence: [a.filename] }));
      } else if (MACRO.includes(ext)) {
        out.push(finding('att-macro', 'Macro-enabled Office file', `"${a.filename}" can contain macros that install malware.`, { evidence: [a.filename] }));
      } else if (ARCHIVE.includes(ext)) {
        const protectedHint = /\b(?:password|passcode|pwd)\s*(?:is|:|=)\s*\S+/i.test(ctx.body);
        out.push(protectedHint
          ? finding('att-protected-archive', 'Password-protected archive', `"${a.filename}" is an archive and the email gives its password — a trick to stop virus scanning.`, { evidence: [a.filename] })
          : finding('att-archive', 'Compressed attachment', `"${a.filename}" — archives can hide malicious files from filters.`, { evidence: [a.filename] }));
      }
    }
    facts.dangerous = out.some((f) => f.points >= 8);
    return out;
  },
};

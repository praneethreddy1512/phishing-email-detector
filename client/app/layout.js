import './globals.css';

export const metadata = {
  title: 'Phishing Email Detector',
  description: 'Analyze an email for phishing indicators using an explainable rule-based risk engine.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

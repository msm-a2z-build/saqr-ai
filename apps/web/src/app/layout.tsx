import type { Metadata } from "next";

import { AppProvider } from "@/components/Shell";
import { PRODUCT } from "@/lib/i18n";
import "./globals.css";

export const metadata: Metadata = {
  title: PRODUCT.en,
  description: "The internal Saqr AI console: runs, approvals, models and the chat stream.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" dir="ltr" data-theme="dark">
      <body>
        <AppProvider>{children}</AppProvider>
      </body>
    </html>
  );
}

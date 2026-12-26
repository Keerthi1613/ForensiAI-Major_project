import React, { useEffect, useState } from "react";
import { Outlet } from "react-router-dom";
import Sidebar from "../components/Sidebar.jsx";
import Navbar from "../components/Navbar.jsx";
import FloatingChatbot from "../components/FloatingChatbot.jsx";

export default function MainLayout() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [isDesktop, setIsDesktop] = useState(() =>
    typeof window !== "undefined" ? window.innerWidth >= 1024 : true
  );

  useEffect(() => {
    const handleResize = () => {
      const desktop = window.innerWidth >= 1024;
      setIsDesktop(desktop);
      if (desktop) {
        setMobileSidebarOpen(false);
      }
    };
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  // Synchronized with Sidebar widths: 64px (collapsed) / 232px (expanded)
  const sidebarWidthValue = sidebarCollapsed ? 64 : 232;
  const sidebarWidthClass = sidebarCollapsed ? "lg:pl-[64px]" : "lg:pl-[232px]";

  return (
    <div className="min-h-screen bg-background text-text-primary antialiased overflow-x-hidden transition-colors duration-200">
      {/* Mobile backdrop */}
      <div
        className={`fixed inset-0 z-40 bg-black/55 backdrop-blur-[2px] transition-opacity duration-200 lg:hidden ${
          mobileSidebarOpen ? "opacity-100" : "pointer-events-none opacity-0"
        }`}
        onClick={() => setMobileSidebarOpen(false)}
        aria-hidden="true"
      />

      <Sidebar
        collapsed={sidebarCollapsed}
        mobileOpen={mobileSidebarOpen}
        onMobileOpenChange={setMobileSidebarOpen}
        onToggleCollapsed={() => setSidebarCollapsed((v) => !v)}
      />

      <div className={`flex flex-col min-h-screen transition-[padding] duration-300 ease-in-out ${sidebarWidthClass}`}>
        <Navbar
          onOpenMobileSidebar={() => setMobileSidebarOpen(true)}
          sidebarWidth={isDesktop ? sidebarWidthValue : 0}
        />

        <main className="flex-1 w-full px-4 sm:px-6 lg:px-8 pt-[76px] pb-12">
          <div className="max-w-[1600px] mx-auto w-full">
            <Outlet />
          </div>
        </main>
      </div>

      <FloatingChatbot />
    </div>
  );
}

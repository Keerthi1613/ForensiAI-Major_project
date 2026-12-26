import React from "react";

export default function MessageBubble({ role, content }) {
  const isUser = role === "user";

  return (
    <div className={`flex ${isUser ? "justify-end" : "justify-start"} my-2`}>
      <div
        className={[
          "max-w-[85%] rounded-md px-4 py-3 shadow-tactical border",
          "whitespace-pre-wrap text-sm leading-relaxed",
          isUser
            ? "bg-primary/15 border-primary/35 text-text-primary"
            : "bg-elevated border-divider text-text-primary"
        ].join(" ")}
      >
        {content}
      </div>
    </div>
  );
}


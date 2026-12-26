import React from "react";
import { formatTimestamp } from "../utils/formatUtils.js";
import { getRiskBadgeClass, getRiskDotClass } from "../utils/riskUtils.js";

export default function AlertTable({ rows, onRowClick, selectedId }) {
  return (
    <div className="overflow-x-auto rounded-md border border-divider bg-surface shadow-tactical">
      <table className="min-w-full text-sm">
        <thead className="bg-elevated">
          <tr>
            <th className="px-4 py-3 text-left font-semibold text-text-secondary">Timestamp</th>
            <th className="px-4 py-3 text-left font-semibold text-text-secondary">User</th>
            <th className="px-4 py-3 text-left font-semibold text-text-secondary">IP Address</th>
            <th className="px-4 py-3 text-left font-semibold text-text-secondary">Action</th>
            <th className="px-4 py-3 text-left font-semibold text-text-secondary">Risk Level</th>
          </tr>
        </thead>
        <tbody>
          {rows.length ? (
            rows.map((row) => {
              const isSelected = selectedId && row.id === selectedId;
              return (
                <tr
                  key={row.id}
                  onClick={() => onRowClick?.(row)}
                  role={onRowClick ? "button" : undefined}
                  className={[
                    "border-t border-divider/70 transition-colors",
                    onRowClick ? "hover:bg-elevated cursor-pointer" : "",
                    isSelected ? "bg-primary/10" : ""
                  ].join(" ")}
                >
                  <td className="px-4 py-3 text-text-primary whitespace-nowrap">
                    {formatTimestamp(row.timestamp)}
                  </td>
                  <td className="px-4 py-3 text-text-primary whitespace-nowrap">{row.user}</td>
                  <td className="px-4 py-3 text-text-primary whitespace-nowrap">{row.sourceIp}</td>
                  <td className="px-4 py-3 text-text-secondary">{row.action}</td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span className={getRiskBadgeClass(row.riskLevel)}>
                      <span className={`inline-block h-1.5 w-1.5 rounded-full ${getRiskDotClass(row.riskLevel)} mr-2`} />
                      {row.riskLevel}
                    </span>
                  </td>
                </tr>
              );
            })
          ) : (
            <tr>
              <td colSpan={5} className="px-4 py-10 text-center text-text-muted">
                No matching incidents.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}


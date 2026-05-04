import { ReactNode } from "react";

type Props = {
  headers: string[];
  rows: ReactNode[][];
};

export default function DataTable({ headers, rows }: Props) {
  return (
    <div className="panel overflow-hidden">
      <table className="table-grid">
        <thead>
          <tr>
            {headers.map((header) => (
              <th key={header}>{header}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, cellIndex) => (
                <td key={cellIndex}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

import { Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import Scanner from "./pages/Scanner";
import Result from "./pages/Result";
import Intel from "./pages/Intel";
import History from "./pages/History";
import AnalyticsPage from "./pages/AnalyticsPage";
import About from "./pages/About";
export default function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Scanner />} />
        <Route path="/scan/:id" element={<Result />} />
        <Route path="/intel" element={<Intel />} />
        <Route path="/history" element={<History />} />
        <Route path="/analytics" element={<AnalyticsPage />} />
        <Route path="/about" element={<About />} />
        <Route path="*" element={<Scanner />} />
      </Routes>
    </Layout>
  );
}

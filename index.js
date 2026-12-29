import express from "express";

const app = express();

const port = process.env.PORT || 5000;

app.use(express.json());
app.use(cors());

app.get("/", (req, res) => {
  res.send("WedPlan Backend Server is Running!");
});

app.listen(port, () => {
  console.log(`WedPlan Server running on port ${port}`);
});

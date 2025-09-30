
const mongoose = require("mongoose");

const refreshTokenSchema = new mongoose.Schema(
  {
    jti: { type: String, required: true, unique: true }, 
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    expiresAt: { type: Date, required: true },
    createdAt: { type: Date, default: Date.now },
    revokedAt: { type: Date },
    replacedBy: { type: String }, 
  },
  {
    timestamps: true,
  }
);


refreshTokenSchema.virtual("isExpired").get(function () {
  return Date.now() >= this.expiresAt;
});

refreshTokenSchema.virtual("isActive").get(function () {
  return !this.revokedAt && !this.isExpired;
});


refreshTokenSchema.index({ jti: 1 }, { unique: true });
refreshTokenSchema.index({ user: 1 });

module.exports = mongoose.model("RefreshToken", refreshTokenSchema);

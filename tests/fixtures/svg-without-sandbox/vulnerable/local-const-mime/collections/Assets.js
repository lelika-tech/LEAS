const ACCEPTED_UPLOADS = ["image/*", "video/mp4"];

module.exports = {
  slug: "assets",
  upload: {
    staticDir: "public/assets",
    mimeTypes: ACCEPTED_UPLOADS,
  },
  fields: [{ name: "caption", type: "text" }],
};

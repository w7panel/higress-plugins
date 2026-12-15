module.exports = {
  module: {
    rules: [{
      test: /ip2region_v[46]\.xdb$/,
      loader: require.resolve('./xdb-loader.cjs'),
      type: 'asset/resource',
      generator: { filename: 'ip-region/[name].[contenthash:8].bin', publicPath: '' },
    }],
  },
}
